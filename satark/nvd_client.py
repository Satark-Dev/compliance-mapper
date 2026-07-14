"""NVD CVE API 2.0 client: single lookup + incremental polling of modified CVEs."""
import time, datetime as dt, urllib.parse, urllib.request, json

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD-internal placeholders that carry no real CWE information.
# Excluded at parse time so they don't pollute the CWE list or the backlog.
_NVD_CWE_SKIP = {"NVD-CWE-noinfo", "NVD-CWE-Other"}


class NVDClient:
    def __init__(self, api_key=None):
        self.api_key = (api_key or "").strip() or None
        # ~50 req/30s with key, ~5 req/30s without
        self.delay = 0.8 if self.api_key else 6.5
        self._last = 0.0

    def _throttle(self):
        wait = self.delay - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()

    def _get(self, params):
        self._throttle()
        url = BASE + "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, headers={"User-Agent": "SatarkMapper/1.0"})
        if self.api_key:
            req.add_header("apiKey", self.api_key)
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return json.loads(r.read().decode("utf-8"))
            except Exception as e:
                if attempt == 3:
                    raise
                time.sleep(2 ** attempt * 2)
        return None

    @staticmethod
    def parse_record(cve):
        """Parse a CVE object from the NVD API response.

        CWE extraction: skips NVD placeholder values (NVD-CWE-noinfo,
        NVD-CWE-Other) so only real CWE IDs reach the mapping engine.
        CVSS: checks v4.0 first, then v3.1, v3.0, v2 (takes highest available).
        """
        cwes = []
        for w in cve.get("weaknesses", []):
            for desc in w.get("description", []):
                v = desc.get("value", "")
                if v.startswith("CWE-") and v not in _NVD_CWE_SKIP and v not in cwes:
                    cwes.append(v)

        score, sev = None, None
        m = cve.get("metrics", {})
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if m.get(key):
                cd = m[key][0].get("cvssData", {})
                score = cd.get("baseScore")
                sev   = cd.get("baseSeverity") or m[key][0].get("baseSeverity")
                break

        en = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
        )
        return {
            "id":           cve.get("id"),
            "cwes":         cwes,
            "cvss":         score,
            "severity":     sev,
            "published":    cve.get("published"),
            "lastModified": cve.get("lastModified"),
            "description":  en,
            "vuln_status":  cve.get("vulnStatus", ""),
            "cve_source":   "nvd",
        }

    def get_page(self, start_index, per=2000, extra=None):
        """Fetch one page of the full CVE set (no date filter). Returns (records, total)."""
        params = {"resultsPerPage": per, "startIndex": start_index}
        if extra:
            params.update(extra)
        data = self._get(params) or {}
        recs  = [self.parse_record(v["cve"]) for v in data.get("vulnerabilities", [])]
        return recs, data.get("totalResults", 0)

    def get_cve(self, cve_id):
        data  = self._get({"cveId": cve_id})
        vulns = (data or {}).get("vulnerabilities", [])
        return self.parse_record(vulns[0]["cve"]) if vulns else None

    def poll_modified(self, since_iso, until_iso=None):
        """Yield parsed CVE records modified in [since_iso, until_iso]. Paginates."""
        until_iso = until_iso or dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000")
        start, per = 0, 2000
        while True:
            data  = self._get({
                "lastModStartDate": since_iso,
                "lastModEndDate":   until_iso,
                "resultsPerPage":   per,
                "startIndex":       start,
            })
            if not data:
                break
            vulns = data.get("vulnerabilities", [])
            for v in vulns:
                yield self.parse_record(v["cve"])
            total  = data.get("totalResults", 0)
            start += per
            if start >= total or not vulns:
                break
