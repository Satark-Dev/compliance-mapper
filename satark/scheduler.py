"""Background poller: periodically pulls modified CVEs from NVD, resolves
CWEs to compliance controls, and refreshes CISA KEV + EPSS scores."""
import threading, time, datetime as dt, json

# NVD had a known internal processing issue; CVEs modified before this date
# may never appear in incremental polls without this reset.
_NVD_RESET_WATERMARK = "2025-02-26T00:00:00.000"


class Poller:
    def __init__(self, engine, nvd, store, enrich_mod, interval_min=30, use_enrich=True):
        self.engine      = engine
        self.nvd         = nvd
        self.store       = store
        self.enrich      = enrich_mod
        self.interval    = max(5, interval_min) * 60
        self.use_enrich  = use_enrich
        self._stop       = threading.Event()
        self._thread     = None
        self._kev        = {}   # {cve_id: metadata_dict} — refreshed each run
        self.status      = {
            "running":        False,
            "last_run":       None,
            "last_error":     None,
            "added_last_run": 0,
            "kev_count":      0,
            "kev_matched_db": 0,
            "next_run_in":    None,
        }

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self.status["running"] = True

    def stop(self):
        self._stop.set()
        self.status["running"] = False

    def _watermark(self):
        wm = self.store.get_kv("last_modified_wm")
        if wm:
            # Apply NVD reset: watermarks before the cutoff miss enriched CVEs
            return wm if wm >= _NVD_RESET_WATERMARK else _NVD_RESET_WATERMARK
        # First run: last 7 days
        return (dt.datetime.utcnow() - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S.000")

    def run_once(self):
        try:
            # 1. Refresh CISA KEV (full list, fast fetch, dict keyed by CVE ID)
            if self.use_enrich:
                kev = self.enrich.fetch_kev()
                if kev:               # keep previous if network failed (empty dict)
                    self._kev = kev
                self.status["kev_count"] = len(self._kev)

            # 2. Poll NVD for modified CVEs
            since = self._watermark()
            until = dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000")
            added   = 0
            new_ids = []

            for rec in self.nvd.poll_modified(since, until):
                res = self.engine.resolve_cwes(rec["cwes"])
                rec["mapping"]        = res["mapping"]
                rec["mapped_count"]   = res["control_count"]
                rec["framework_count"] = res["framework_count"]
                rec["epss"]           = None
                self.store.upsert_cve(rec)
                added += 1
                new_ids.append(rec["id"])

            # 3. Atomic KEV refresh — runs after upserts so new CVEs get flags
            if self.use_enrich and self._kev:
                matched = self.store.update_kev_full(self._kev)
                self.status["kev_matched_db"] = matched

            # 4. EPSS scores for newly ingested CVEs
            if self.use_enrich and new_ids:
                epss = self.enrich.fetch_epss(new_ids[:500])
                for cid, scores in epss.items():
                    row = self.store.get(cid)
                    if not row:
                        continue
                    row["cwes"]            = json.loads(row["cwes"]) if isinstance(row.get("cwes"), str) else []
                    row["mapping"]         = json.loads(row["mapping"]) if isinstance(row.get("mapping"), str) else {}
                    row["lastModified"]    = row["last_modified"]
                    row["epss"]            = scores["epss"]
                    row["epss_percentile"] = scores["percentile"]
                    self.store.upsert_cve(row)

            self.store.set_kv("last_modified_wm", until)
            self.status.update({
                "last_run":       until,
                "added_last_run": added,
                "last_error":     None,
            })
        except Exception as e:
            self.status["last_error"] = str(e)

    def _loop(self):
        while not self._stop.is_set():
            self.run_once()
            for _ in range(self.interval):
                if self._stop.is_set():
                    break
                self.status["next_run_in"] = self.interval - _
                time.sleep(1)
