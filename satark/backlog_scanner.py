"""Background scanner: re-checks backlogged CVEs against all 8 sources
for newly available CWE assignments. Runs as a daemon thread.

Backlogged = CVEs stored with empty/None CWEs or NVD-CWE-Other/noinfo.
Each scan checks a batch (default 50), prioritising CVEs never checked.
New findings are logged, stored, and exposed via API.
"""

import json, threading, time, datetime as dt, logging
from satark import sources

logger = logging.getLogger(__name__)


class BacklogScanner:
    def __init__(self, engine, store, interval_min=30, batch_size=50,
                 nvd_api_key=None):
        self.engine = engine
        self.store = store
        self.interval = max(5, interval_min) * 60
        self.batch_size = max(10, min(200, batch_size))
        self.nvd_api_key = nvd_api_key
        self._stop = threading.Event()
        self._thread = None
        self.status = {
            "running": False,
            "last_run": None,
            "last_error": None,
            "total_backlog": 0,
            "checked_this_run": 0,
            "resolved_this_run": 0,
            "cumulative_checked": 0,
            "cumulative_resolved": 0,
            "recent_finds": [],
            "next_run_in": None,
        }
        self._findings_lock = threading.Lock()

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="backlog-scanner")
        self._thread.start()
        self.status["running"] = True
        logger.info("Backlog scanner started (interval=%ds, batch=%d)",
                     self.interval, self.batch_size)

    def stop(self):
        self._stop.set()
        self.status["running"] = False
        logger.info("Backlog scanner stopped")

    def run_once(self):
        backlog = self.store.backlog_ids()
        self.status["total_backlog"] = len(backlog)
        if not backlog:
            self.status["last_run"] = dt.datetime.utcnow().isoformat()
            self.status["checked_this_run"] = 0
            self.status["resolved_this_run"] = 0
            return

        batch = backlog[:self.batch_size]
        checked = 0
        resolved = 0

        for cve_id in batch:
            if self._stop.is_set():
                break
            try:
                result = sources.resolve_cwe_best(cve_id,
                                                  api_key=self.nvd_api_key)
                checked += 1
                if result and result.get("cwes"):
                    find = self._update_store(
                        cve_id, result["cwes"],
                        result.get("sources_consulted", []))
                    if find:
                        resolved += 1
                        logger.info(
                            "Backlog resolved: %s CWEs %s -> %s (from %s)",
                            cve_id, find["old_cwes"], find["new_cwes"],
                            find["sources"])
                        with self._findings_lock:
                            self.status["recent_finds"].append({
                                "timestamp":
                                    dt.datetime.utcnow().isoformat(),
                                "cve_id": cve_id,
                                "old_cwes": find["old_cwes"],
                                "new_cwes": find["new_cwes"],
                                "sources": find["sources"],
                            })
                            self.status["recent_finds"] = \
                                self.status["recent_finds"][-20:]
                else:
                    self.store.touch_backlog_checked(cve_id)
            except Exception as e:
                logger.warning("Backlog check failed for %s: %s", cve_id, e)
            if not self._stop.is_set():
                time.sleep(0.25)

        now = dt.datetime.utcnow().isoformat()
        self.status["last_run"] = now
        self.status["checked_this_run"] = checked
        self.status["resolved_this_run"] = resolved
        self.status["cumulative_checked"] += checked
        self.status["cumulative_resolved"] += resolved
        self.status["last_error"] = None

    def _update_store(self, cve_id, new_cwes, sources_used):
        row = self.store.get(cve_id)
        if not row:
            return None
        old_cwes = (json.loads(row["cwes"])
                    if isinstance(row.get("cwes"), str) else
                    (row.get("cwes") or []))
        if not new_cwes:
            return None
        res = self.engine.resolve_cwes(new_cwes)
        rec = {
            "id": cve_id,
            "cwes": new_cwes,
            "cvss": row.get("cvss"),
            "severity": row.get("severity"),
            "published": row.get("published"),
            "lastModified": row.get("last_modified"),
            "kev": row.get("kev", 0),
            "epss": row.get("epss"),
            "mapped_count": res["control_count"],
            "framework_count": res["framework_count"],
            "mapping": res["mapping"],
            "description": row.get("description", ""),
        }
        self.store.upsert_cve(rec)
        self.store.touch_backlog_checked(cve_id)
        return {"cve_id": cve_id, "old_cwes": old_cwes,
                "new_cwes": new_cwes, "sources": sources_used,
                "mapping": res["mapping"]}

    def _loop(self):
        while not self._stop.is_set():
            self.run_once()
            for _ in range(self.interval):
                if self._stop.is_set():
                    break
                self.status["next_run_in"] = self.interval - _
                time.sleep(1)
