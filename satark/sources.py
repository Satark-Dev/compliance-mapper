"""Multi-source CVE/CWE ingestion with provenance tracking.

Source priority for CWE assignments (highest to lowest):
  1. CNA (CVE v5 record CNA problemTypes)
  2. ADP (CVE v5 record ADP problemTypes — CISA Vulnrichment, others)
  3. NVD (traditional NVD API 2.0)
  4. OSV (Google OSV ecosystem feeds)
  5. CIRCL (aggregated from 40+ sources)

Each CWE assignment carries provenance dict.
"""
import json, os, sys, time, csv, urllib.request, urllib.error, urllib.parse, datetime as dt

CIRCL_API = "https://vulnerability.circl.lu/api"
OSV_API = "https://api.osv.dev/v1"
IMPROXY_TIMEOUT = 15
USER_AGENT = "SatarkMapper/1.0"

# ── helpers ──────────────────────────────────────────────────

def _req(url, headers=None, data=None, method="GET", timeout=IMPROXY_TIMEOUT):
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    except Exception:
        return None

# ── CIRCL Vulnerability-Lookup ──────────────────────────────

def fetch_circl(cve_id):
    """Fetch CVE from CIRCL Vulnerability-Lookup.
    Returns None or parsed dict with CWEs from all sources.
    """
    url = f"{CIRCL_API}/v1/cve/{cve_id.upper()}"
    data = _req(url)
    if not data:
        return None
    cwes = set()
    provenance = []
    for container_key in ("containers",):
        containers = data.get("containers", {})
        for source_type, source_key in [("CNA", "cna"), ("ADP", "adp")]:
            container = containers.get(source_key)
            if isinstance(container, dict):
                pts = container.get("problemTypes", [])
                provider = container.get("providerMetadata", {}).get("shortName", "")
                ts = container.get("providerMetadata", {}).get("dateUpdated", "")
                for pt in pts:
                    for desc in pt.get("descriptions", []):
                        if desc.get("type") == "CWE" and desc.get("cweId"):
                            cwid = desc["cweId"].strip()
                            cwes.add(cwid)
                            provenance.append({
                                "cwe": cwid,
                                "source": source_type,
                                "source_name": provider,
                                "timestamp": ts
                            })
            elif isinstance(container, list):
                for c in container:
                    pts = c.get("problemTypes", [])
                    provider = c.get("providerMetadata", {}).get("shortName", "")
                    ts = c.get("providerMetadata", {}).get("dateUpdated", "")
                    for pt in pts:
                        for desc in pt.get("descriptions", []):
                            if desc.get("type") == "CWE" and desc.get("cweId"):
                                cwid = desc["cweId"].strip()
                                cwes.add(cwid)
                                provenance.append({
                                    "cwe": cwid,
                                    "source": source_type,
                                    "source_name": provider,
                                    "timestamp": ts
                                })
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "circl", "raw": data}

# ── OSV (Google) ────────────────────────────────────────────

def fetch_osv(cve_id):
    url = f"{OSV_API}/vulns/{cve_id.upper()}"
    data = _req(url)
    if not data:
        return None
    cwes = set()
    provenance = []
    for alias in data.get("aliases", []):
        if alias.upper() == cve_id.upper():
            for ref in data.get("references", []):
                pass
    for db_specific in [data.get("database_specific", {})]:
        cwe_ids = db_specific.get("cwe_ids", [])
        for c in cwe_ids:
            cid = c.strip()
            if not cid.startswith("CWE-"):
                cid = f"CWE-{cid}"
            cwes.add(cid)
            provenance.append({
                "cwe": cid, "source": "OSV",
                "source_name": data.get("database_specific", {}).get("source", "osv"),
                "timestamp": data.get("published", "")
            })
    for severity in data.get("severity", []):
        if severity.get("type") == "CVSS_V3":
            pass
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "osv", "raw": data}

# ── NVD (traditional, already exists in nvd_client) ──────────
# This is a lightweight wrapper; nvd_client is the full implementation

def fetch_nvd_lite(cve_id, api_key=None):
    """Quick single-CVE fetch via NVD 2.0 API. Returns CWEs + metadata."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id.upper()}"
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        hdrs["apiKey"] = api_key
    data = _req(url, headers=hdrs)
    if not data:
        return None
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None
    cve = vulns[0].get("cve", {})
    cwes = set()
    provenance = []
    for w in cve.get("weaknesses", []):
        for desc in w.get("description", []):
            v = desc.get("value", "")
            source = desc.get("source", "nvd@nist.gov")
            if v.startswith("CWE-") and "NVD-CWE" not in v:
                cwes.add(v)
                provenance.append({
                    "cwe": v, "source": "NVD",
                    "source_name": source,
                    "timestamp": cve.get("lastModified", "")
                })
    score, sev = None, None
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(key):
            cd = m[key][0].get("cvssData", {})
            score = cd.get("baseScore")
            sev = cd.get("baseSeverity") or m[key][0].get("baseSeverity")
            break
    en = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "nvd",
            "cvss": score, "severity": sev, "description": en,
            "published": cve.get("published"), "lastModified": cve.get("lastModified"),
            "raw": cve}

# ── CVEProject cvelist (CVE v5 format) ──────────────────────

CVELISTV5_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
WPSCAN_API = "https://wpscan.com/api/v3"

def fetch_cvelist(cve_id):
    """Fetch CVE from CVEProject cvelistV5 GitHub (CVE v5 format).
    CNAs often include CWEs before NVD analyzes them.
    Path: cvelistV5/main/cves/{year}/{prefix}/{cve_id}.json
    Where prefix = Nxxx (first digit of seq).
    """
    cve_id = cve_id.upper().strip()
    parts = cve_id.split("-")
    if len(parts) != 3:
        return None
    year, seq = parts[1], parts[2]
    seq_i = int(seq)
    if seq_i < 1000:
        prefix = "0xxx"
    else:
        prefix = f"{seq_i // 1000}xxx"
    url = f"{CVELISTV5_RAW}/cves/{year}/{prefix}/{cve_id}.json"
    data = _req(url)
    if not data:
        return None
    cwes = set()
    provenance = []
    containers = data.get("containers", {})
    for source_type in ("cna",):
        container = containers.get(source_type, {})
        provider = container.get("providerMetadata", {}).get("shortName", "")
        ts = container.get("providerMetadata", {}).get("dateUpdated", "")
        for pt in container.get("problemTypes", []):
            for desc in pt.get("descriptions", []):
                if desc.get("type") == "CWE" and desc.get("cweId"):
                    cwid = desc["cweId"].strip()
                    cwes.add(cwid)
                    provenance.append({
                        "cwe": cwid, "source": "CNA",
                        "source_name": provider, "timestamp": ts
                    })
    for adp in containers.get("adp", []):
        provider = adp.get("providerMetadata", {}).get("shortName", "")
        ts = adp.get("providerMetadata", {}).get("dateUpdated", "")
        for pt in adp.get("problemTypes", []):
            for desc in pt.get("descriptions", []):
                if desc.get("type") == "CWE" and desc.get("cweId"):
                    cwid = desc["cweId"].strip()
                    cwes.add(cwid)
                    provenance.append({
                        "cwe": cwid, "source": "ADP",
                        "source_name": provider, "timestamp": ts
                    })
    desc = ""
    for d in containers.get("cna", {}).get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "cvelist", "description": desc, "raw": data}

# ── CISA Vulnrichment ADP ──────────────────────────────────

VULNRICHMENT_RAW = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"

def fetch_vulnrichment(cve_id):
    """Fetch CVE from CISA Vulnrichment ADP repo.
    CISA adds CWE annotations to NVD-backlogged CVEs.
    """
    cve_id = cve_id.upper().strip()
    parts = cve_id.split("-")
    if len(parts) != 3:
        return None
    year, seq = parts[1], parts[2]
    seq_i = int(seq)
    if seq_i < 1000:
        prefix = "0xxx"
    else:
        prefix = f"{seq_i // 1000}xxx"
    url = f"{VULNRICHMENT_RAW}/{year}/{prefix}/{cve_id}.json"
    data = _req(url)
    if not data:
        return None
    cwes = set()
    provenance = []
    containers = data.get("containers", {})
    for adp in containers.get("adp", []):
        provider = adp.get("providerMetadata", {}).get("shortName", "")
        ts = adp.get("providerMetadata", {}).get("dateUpdated", "")
        for pt in adp.get("problemTypes", []):
            for desc in pt.get("descriptions", []):
                if desc.get("type") == "CWE" and desc.get("cweId"):
                    cwid = desc["cweId"].strip()
                    cwes.add(cwid)
                    provenance.append({
                        "cwe": cwid, "source": "ADP",
                        "source_name": provider, "timestamp": ts
                    })
    for cna_key in ("cna",):
        container = containers.get(cna_key, {})
        provider = container.get("providerMetadata", {}).get("shortName", "")
        ts = container.get("providerMetadata", {}).get("dateUpdated", "")
        for pt in container.get("problemTypes", []):
            for desc in pt.get("descriptions", []):
                if desc.get("type") == "CWE" and desc.get("cweId"):
                    cwid = desc["cweId"].strip()
                    cwes.add(cwid)
                    provenance.append({
                        "cwe": cwid, "source": "CNA",
                        "source_name": provider, "timestamp": ts
                    })
    desc = ""
    for d in containers.get("cna", {}).get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "vulnrichment", "description": desc, "raw": data}

# ── WPScan (WordPress-specific CNA) ────────────────────────

WPSCAN_API = "https://wpscan.com/api/v3"

def fetch_wpscan(cve_id):
    """Fetch WordPress CVE from WPScan API.
    WPScan is a CNA and often assigns CWEs before NVD.
    Returns CWEs if available.
    """
    try:
        url = f"{WPSCAN_API}/cves/{cve_id.upper()}"
        hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read().decode("utf-8"))
    except Exception:
        return None
    cwes = set()
    provenance = []
    # WPScan v3 API returns CWE in the response
    cwe_raw = data.get("cwe", "") if isinstance(data, dict) else ""
    if cwe_raw and cwe_raw.startswith("CWE-"):
        cwes.add(cwe_raw.strip())
        provenance.append({
            "cwe": cwe_raw.strip(), "source": "CNA",
            "source_name": "WPScan",
            "timestamp": data.get("published_date", "")
        })
    elif cwe_raw and cwe_raw.isdigit():
        cid = f"CWE-{cwe_raw}"
        cwes.add(cid)
        provenance.append({
            "cwe": cid, "source": "CNA",
            "source_name": "WPScan",
            "timestamp": data.get("published_date", "")
        })
    desc = data.get("description", "") if isinstance(data, dict) else ""
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "wpscan", "description": desc, "raw": data}

# ── Wordfence Intelligence ─────────────────────────────────

WORDFENCE_API = "https://www.wordfence.com/api/intelligence/v1"

def fetch_wordfence(cve_id):
    """Fetch WordPress CVE from Wordfence Intelligence API.
    Wordfence is a CNA and provides CWE data before NVD.
    """
    try:
        url = f"{WORDFENCE_API}/cve/{cve_id.upper()}"
        hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read().decode("utf-8"))
    except Exception:
        return None
    cwes = set()
    provenance = []
    if isinstance(data, dict):
        for cwe_item in data.get("cwe", []):
            if isinstance(cwe_item, dict):
                cwid = cwe_item.get("id", "")
                if cwid and cwid.startswith("CWE-"):
                    cwes.add(cwid.strip())
                    provenance.append({
                        "cwe": cwid.strip(), "source": "CNA",
                        "source_name": "Wordfence",
                        "timestamp": data.get("published", "")
                    })
        desc = data.get("description", "")
    else:
        desc = ""
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "wordfence", "description": desc, "raw": data}

# ── Fraunhofer FKIE NVD Mirror ─────────────────────────────
# Alternative NVD feed that processes data faster than the official API.
# Same data format as NVD but may have newer analysis results.

FKIE_RAW = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main"

def fetch_fkie(cve_id):
    """Fetch CVE from Fraunhofer FKIE NVD mirror.
    Same NVD data, but may be updated faster than the official API.
    """
    cve_id = cve_id.upper().strip()
    parts = cve_id.split("-")
    if len(parts) != 3:
        return None
    year, seq = parts[1], parts[2]
    seq_padded = seq.zfill(4)
    prefix = f"CVE-{year}-{seq_padded[:2]}xx"
    url = f"{FKIE_RAW}/CVE-{year}/{prefix}/{cve_id}.json"
    data = _req(url)
    if not data:
        return None
    # FKIE uses NVD format — parse weaknesses
    cve = data.get("cve", {})
    cwes = set()
    provenance = []
    for w in cve.get("weaknesses", []):
        for desc in w.get("description", []):
            v = desc.get("value", "")
            source = desc.get("source", "nvd@nist.gov")
            if v.startswith("CWE-") and "NVD-CWE" not in v:
                cwes.add(v)
                provenance.append({
                    "cwe": v, "source": "NVD",
                    "source_name": f"FKIE/{source}",
                    "timestamp": cve.get("lastModified", "")
                })
    score, sev = None, None
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(key):
            cd = m[key][0].get("cvssData", {})
            score = cd.get("baseScore")
            sev = cd.get("baseSeverity") or m[key][0].get("baseSeverity")
            break
    en = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"cwes": sorted(cwes), "provenance": provenance,
            "source": "fkie",
            "cvss": score, "severity": sev, "description": en,
            "published": cve.get("published"), "lastModified": cve.get("lastModified"),
            "raw": cve}

# ── Unified resolver: best CWE from all sources ────────────

def resolve_cwe_best(cve_id, api_key=None):
    """Query all available sources for CWE assignments, return merged
    CWEs with full provenance. Source priority: CNA > ADP > NVD > OSV > CIRCL.
    
    Returns dict with:
      - cwes: list of CWE-XXXX strings (deduplicated)
      - provenance: list of per-CWE provenance records
      - cvss, severity, description: best available
      - sources_consulted: which sources returned data
    """
    all_cwes = {}
    all_prov = []
    best_meta = {"cvss": None, "severity": None, "description": "",
                 "published": None, "lastModified": None}
    sources_consulted = []
    priority_order = ["CNA", "ADP", "NVD", "OSV", "CIRCL"]

    # 1. CNA from cvelist (fast, authoritative)
    r = fetch_cvelist(cve_id)
    if r:
        sources_consulted.append("cvelist")
        for p in r.get("provenance", []):
            if p["source"] == "CNA":
                all_cwes[p["cwe"]] = p
        all_prov.extend(r.get("provenance", []))
        if r.get("description") and not best_meta["description"]:
            best_meta["description"] = r["description"]

    # 2. CISA Vulnrichment ADP (CWE from CISA analysis)
    r = fetch_vulnrichment(cve_id)
    if r:
        sources_consulted.append("vulnrichment")
        for p in r.get("provenance", []):
            if p["source"] == "ADP" and p["cwe"] not in all_cwes:
                all_cwes[p["cwe"]] = p
        for p in r.get("provenance", []):
            if p["cwe"] not in [x["cwe"] for x in all_prov]:
                all_prov.append(p)
        if r.get("description") and not best_meta["description"]:
            best_meta["description"] = r["description"]

    # 3. NVD (traditional)
    r = fetch_nvd_lite(cve_id, api_key)
    if r:
        sources_consulted.append("nvd")
        for p in r.get("provenance", []):
            if p["cwe"] not in all_cwes:
                all_cwes[p["cwe"]] = p
        all_prov.extend(r.get("provenance", []))
        if r.get("cvss") is not None and best_meta["cvss"] is None:
            best_meta["cvss"] = r["cvss"]
            best_meta["severity"] = r["severity"]
        if r.get("description") and not best_meta["description"]:
            best_meta["description"] = r["description"]
        if r.get("published"):
            best_meta["published"] = r["published"]
        if r.get("lastModified"):
            best_meta["lastModified"] = r["lastModified"]

    # 4. FKIE NVD mirror (faster NVD data propagation)
    r = fetch_fkie(cve_id)
    if r:
        sources_consulted.append("fkie")
        for p in r.get("provenance", []):
            if p["cwe"] not in all_cwes:
                all_cwes[p["cwe"]] = p
        all_prov.extend(r.get("provenance", []))
        if r.get("description") and not best_meta["description"]:
            best_meta["description"] = r["description"]

    # 5. WPScan (WordPress CNA - fast CWE before NVD analysis)
    r = fetch_wpscan(cve_id)
    if r:
        sources_consulted.append("wpscan")
        for p in r.get("provenance", []):
            if p["cwe"] not in all_cwes:
                all_cwes[p["cwe"]] = p
        all_prov.extend(r.get("provenance", []))
        if r.get("description") and not best_meta["description"]:
            best_meta["description"] = r["description"]

    # 5. Wordfence (WordPress CNA - alternative WP CWE source)
    r = fetch_wordfence(cve_id)
    if r:
        sources_consulted.append("wordfence")
        for p in r.get("provenance", []):
            if p["cwe"] not in all_cwes:
                all_cwes[p["cwe"]] = p
        all_prov.extend(r.get("provenance", []))
        if r.get("description") and not best_meta["description"]:
            best_meta["description"] = r["description"]

    # 6. OSV (ecosystem maintainers)
    r = fetch_osv(cve_id)
    if r:
        sources_consulted.append("osv")
        for p in r.get("provenance", []):
            if p["cwe"] not in all_cwes:
                all_cwes[p["cwe"]] = p
        all_prov.extend(r.get("provenance", []))

    # 7. CIRCL (aggregated, broadest but lowest priority)
    r = fetch_circl(cve_id)
    if r:
        sources_consulted.append("circl")
        for p in r.get("provenance", []):
            if p["cwe"] not in all_cwes:
                all_cwes[p["cwe"]] = p
        all_prov.extend(r.get("provenance", []))

    return {
        "cwes": sorted(all_cwes.keys()),
        "provenance": all_prov,
        "cvss": best_meta["cvss"],
        "severity": best_meta["severity"],
        "description": best_meta["description"],
        "published": best_meta["published"],
        "lastModified": best_meta["lastModified"],
        "sources_consulted": sources_consulted
    }

# ── CWE→NIST authoritative mapping loader ──────────────────

def load_heimdall_mappings(path=None):
    """Load MITRE heimdall_tools CWE→NIST-800-53 Rev 4 mapping.
    Returns dict: {cwe_id: [nist_control_id, nist_control_name]}
    """
    if path is None:
        path = os.path.join(_data_path(), "mapping_sources", "cwe_nist_heimdall.csv")
    mappings = {}
    if not os.path.exists(path):
        return mappings
    with open(path, encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) >= 4:
                cwe_id = row[0].strip()
                nist_id = row[2].strip()
                nist_name = row[3].strip() if len(row) > 4 else ""
                if cwe_id and nist_id:
                    mappings.setdefault(cwe_id, []).append([nist_id, nist_name, "Direct"])
    return mappings

def _data_path():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, "data")
        if os.path.isdir(p): return p
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
