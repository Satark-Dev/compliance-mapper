#!/usr/bin/env python3
"""
Ingest Red Hat Security Data into satark.db for CVE + CWE coverage.

WHY THIS EXISTS
---------------
Red Hat's security team independently assigns CWE to every CVE that affects
Red Hat products — often faster than NVD and with better chain notation.
Red Hat is a CNA and its CWE assignments sometimes differ from NVD's.
The CWE field supports chains (CWE-190->CWE-125) and alternates
((CWE-190|CWE-125)), giving richer weakness context than NVD's single label.

WHAT IT ADDS
------------
  - CWE for Linux, glibc, kernel, OpenSSL, curl, and thousands of
    open-source package CVEs that affect RHEL/Fedora/CentOS
  - CWE chains — both CWEs are extracted and resolved to controls
  - CVSS v3 scores for CVEs Red Hat has independently scored
  - Fills records that are AWAITING_ANALYSIS in NVD

DATA FLOW
---------
  First run: paginate all Red Hat CVEs (per_page=1000) until last page
  Subsequent: use after=TIMESTAMP watermark — only new/updated records
  --full flag: force a complete re-paginate

API
---
  https://access.redhat.com/hydra/rest/securitydata/cve.json
  No API key required. CC-BY-4.0.
  Attribution: "Red Hat Security Data (access.redhat.com)"

RATE LIMITS
-----------
  Red Hat does not publish a rate limit. 0.2s sleep between pages is
  conservative; increase to 0.5s if you see 429s.

Usage:
    python scripts/ingest_redhat.py          # auto: delta on re-runs
    python scripts/ingest_redhat.py --full   # force full re-paginate
"""
import os, sys, json, time, re, urllib.request, urllib.parse, urllib.error

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from satark.store import Store
from satark.engine import Engine
from app import app_dir

RH_CVE_URL = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
PER_PAGE   = 1000
BATCH_SIZE = 500
PAGE_SLEEP = 0.2    # seconds between pages

_SEV_MAP = {
    "low":       "LOW",
    "moderate":  "MEDIUM",
    "important": "HIGH",
    "critical":  "CRITICAL",
}

_CWE_RE = re.compile(r"CWE-\d+")
_NVD_PLACEHOLDERS = {"NVD-CWE-noinfo", "NVD-CWE-Other"}


# ── API ──────────────────────────────────────────────────────────────────────

def fetch_page(page, after=None):
    """Fetch one page from the Red Hat Security Data API.
    Returns list of raw records, or raises on network error.
    """
    params = {"per_page": str(PER_PAGE), "page": str(page)}
    if after:
        params["after"] = after
    url = RH_CVE_URL + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={
        "User-Agent": "SatarkMapper/1.0",
        "Accept":     "application/json",
    })
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


# ── Parsing ──────────────────────────────────────────────────────────────────

def parse_rh_cwe(cwe_str):
    """Extract CWE IDs from Red Hat's CWE field.

    Handles all observed formats:
      "CWE-79"                   → ["CWE-79"]
      "CWE-190->CWE-125"        → ["CWE-190", "CWE-125"]  (chain)
      "(CWE-190|CWE-125)"       → ["CWE-190", "CWE-125"]  (alternatives)
      "CWE-190->CWE-125->CWE-476" → all three
    Returns deduplicated list, NVD placeholders excluded.
    """
    if not cwe_str:
        return []
    found = _CWE_RE.findall(cwe_str)
    seen  = set()
    result = []
    for c in found:
        if c not in seen and c not in _NVD_PLACEHOLDERS:
            seen.add(c)
            result.append(c)
    return result


def parse_record(item):
    """Parse one Red Hat CVE record into a rec dict for upsert."""
    cve_id = item.get("CVE") or item.get("id", "")
    if not cve_id.startswith("CVE-"):
        return None

    cwes     = parse_rh_cwe(item.get("CWE") or item.get("cwe") or "")
    sev_raw  = (item.get("severity") or "").lower()
    severity = _SEV_MAP.get(sev_raw)

    cvss = item.get("cvss3_score") or item.get("cvss_score")
    if cvss is not None:
        try:
            cvss = float(cvss)
        except (TypeError, ValueError):
            cvss = None

    published = item.get("public_date") or item.get("published") or ""
    if published and "T" not in published:
        published = published.rstrip("Z") + "T00:00:00Z"

    description = (item.get("bugzilla_description") or item.get("details") or
                   item.get("summary") or "").strip()

    return {
        "id":           cve_id,
        "cwes":         cwes,
        "cvss":         cvss,
        "severity":     severity,
        "published":    published,
        "lastModified": published,
        "description":  description,
        "vuln_status":  "PUBLISHED",
        "cve_source":   "redhat",
    }


# ── Core processor ───────────────────────────────────────────────────────────

def ingest(engine, store, watermark=None):
    """Paginate the Red Hat API and upsert all records.
    Returns (total_fetched, total_stored, cwe_filled).
    """
    total_fetched = 0
    total_stored  = 0
    cwe_filled    = 0
    page          = 1
    batch         = []
    t0            = time.time()

    while True:
        for attempt in range(3):
            try:
                records = fetch_page(page, after=watermark)
                break
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    print(f"\n  Rate limited on page {page} — sleeping 30s")
                    time.sleep(30)
                else:
                    print(f"\n  HTTP {e.code} on page {page} (attempt {attempt+1})")
                    time.sleep(5)
            except Exception as e:
                print(f"\n  Page {page} error: {e} (attempt {attempt+1}) — retrying")
                time.sleep(5)
        else:
            print(f"  Giving up on page {page} after 3 attempts.")
            break

        if not records:
            break

        for item in records:
            rec = parse_record(item)
            if rec is None:
                continue
            total_fetched += 1

            if rec["cwes"]:
                res = engine.resolve_cwes(rec["cwes"])
                rec["mapping"]         = res["mapping"]
                rec["mapped_count"]    = res["control_count"]
                rec["framework_count"] = res["framework_count"]
                cwe_filled += 1
            else:
                rec["mapping"]         = {}
                rec["mapped_count"]    = 0
                rec["framework_count"] = 0

            batch.append(rec)
            total_stored += 1

            if len(batch) >= BATCH_SIZE:
                store.upsert_cve_batch(batch)
                batch.clear()

        elapsed = time.time() - t0
        rate    = total_stored / max(elapsed, 0.001)
        print(f"  page={page:>5}  fetched={total_fetched:>7,}  "
              f"cwe_filled={cwe_filled:>6,}  {rate:.0f}/s", end="\r")

        if len(records) < PER_PAGE:
            break  # reached last page
        page += 1
        time.sleep(PAGE_SLEEP)

    if batch:
        store.upsert_cve_batch(batch)

    elapsed = time.time() - t0
    print(f"\n  Finished in {elapsed:.1f}s  ({total_stored/max(elapsed,0.001):.0f}/s)")
    return total_fetched, total_stored, cwe_filled


# ── Entry point ──────────────────────────────────────────────────────────────

def main():
    force_full   = "--full" in sys.argv
    engine       = Engine()
    store        = Store(os.path.join(app_dir(), "appdata", "satark.db"))
    already_done = store.get_kv("redhat_full_done") == "1"

    watermark = None
    if already_done and not force_full:
        watermark = store.get_kv("redhat_wm")

    if watermark:
        print(f"Incremental Red Hat ingest (after={watermark})\n")
    else:
        print("Full Red Hat Security Data ingest (paginating all CVEs)...\n")

    total_fetched, total_stored, cwe_filled = ingest(engine, store, watermark)

    store.set_kv("redhat_full_done", "1")
    store.set_kv("redhat_wm", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    total_db = store.count()
    print(f"\nDone. Processed {total_fetched:,} Red Hat records → {total_stored:,} upserted.")
    print(f"CWE filled from Red Hat: {cwe_filled:,}")
    print(f"Total CVEs in DB: {total_db:,}")

    import sqlite3
    conn    = sqlite3.connect(os.path.join(app_dir(), "appdata", "satark.db"))
    has_cwe = conn.execute(
        "SELECT COUNT(*) FROM cve WHERE cwes != '[]' AND cwes IS NOT NULL"
    ).fetchone()[0]
    conn.close()
    pct = 100 * has_cwe / max(total_db, 1)
    print(f"\nCWE coverage now: {has_cwe:,} / {total_db:,} ({pct:.1f}%)")
    print(f"Still missing CWE: {total_db - has_cwe:,}")


if __name__ == "__main__":
    main()
