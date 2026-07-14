"""Enrichment: CISA KEV (known-exploited) and EPSS (exploit probability)."""
import urllib.request, json, time

KEV_URL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

def fetch_kev():
    """Return {cve_id: kev_metadata_dict} for all CISA KEV entries.

    Metadata keys per entry: cveID, vendorProject, product, vulnerabilityName,
    dateAdded, dueDate, requiredAction, knownRansomwareCampaignUse, notes.
    Returns empty dict on network failure (caller should treat as stale, not empty).
    """
    try:
        req = urllib.request.Request(KEV_URL, headers={"User-Agent": "SatarkMapper/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8"))
        return {v["cveID"]: v for v in data.get("vulnerabilities", [])}
    except Exception:
        return {}

def fetch_epss(cve_ids):
    """Return {cve_id: {"epss": float, "percentile": float}} for given CVE IDs.

    epss: probability (0-1) of exploitation in the next 30 days (FIRST EPSS v4).
    percentile: rank among all ~240k scored CVEs — more actionable for triage.
    Batches 100 IDs per request per FIRST API recommendation.
    """
    out = {}
    ids = list(cve_ids)
    for i in range(0, len(ids), 100):
        batch = ",".join(ids[i:i + 100])
        try:
            url = EPSS_URL + "?cve=" + batch
            req = urllib.request.Request(url, headers={"User-Agent": "SatarkMapper/1.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.loads(r.read().decode("utf-8"))
            for d in data.get("data", []):
                out[d["cve"]] = {
                    "epss":       float(d.get("epss",       0)),
                    "percentile": float(d.get("percentile", 0)),
                }
            time.sleep(0.3)
        except Exception:
            continue
    return out
