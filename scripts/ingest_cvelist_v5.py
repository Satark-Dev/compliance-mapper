#!/usr/bin/env python3
"""
Ingest the full CVE corpus from CVEProject/cvelistV5 into satark.db.

WHY THIS EXISTS
---------------
NVD (post April 2026) fully enriches only ~15-20% of incoming CVEs. The
remaining 80%+ arrive in NVD as AWAITING_ANALYSIS — no CWE, no CVSS. If the
NVD poller is the only ingestion path, those CVEs never enter the DB.

CVEProject/cvelistV5 is the authoritative source: updated every ~7 minutes
from CVE Services, covers 280,000+ published CVEs, and carries CWE from CNAs
(who submit them before NVD analyzes) and the CISA-ADP container (Vulnrichment).

DATA FLOW
---------
  First run:  git clone --depth 1 → walks ALL CVE JSON files → batch-upserts
  Subsequent: git pull             → reads delta.json (only changed records)
  --full flag:                       forces a complete re-walk regardless

STORAGE
-------
Repo lives at  data/cvelistV5/  (persistent, not /tmp).
DB destination: appdata/satark.db  (same DB the app and backfill use).

CWE PRIORITY
------------
  1. CNA container problemTypes[] — most authoritative (the CNA owns the CVE)
  2. ADP containers (especially CISA-ADP / Vulnrichment) — fills NVD gap

Usage:
    python scripts/ingest_cvelist_v5.py          # auto: delta on re-runs
    python scripts/ingest_cvelist_v5.py --full   # force complete re-walk
"""
import os, sys, json, subprocess, time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from satark.store import Store
from satark.engine import Engine
from app import app_dir, load_config

CVELIST_DIR  = os.path.join(BASE, "data", "cvelistV5")
CLONE_URL    = "https://github.com/CVEProject/cvelistV5.git"
BATCH_SIZE   = 500      # records per SQLite transaction
PRINT_EVERY  = 5_000    # console progress interval

_NVD_PLACEHOLDERS = {"NVD-CWE-noinfo", "NVD-CWE-Other"}


# ── Repo management ──────────────────────────────────────────────────────────

def ensure_repo():
    """Clone (first time) or pull (subsequent) data/cvelistV5/.
    Returns True if a fresh clone was performed (triggers full walk)."""
    git_dir = os.path.join(CVELIST_DIR, ".git")
    if not os.path.isdir(git_dir):
        print("Cloning CVEProject/cvelistV5 (depth 1) — this may take several minutes...")
        os.makedirs(os.path.dirname(CVELIST_DIR), exist_ok=True)
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch",
             "--branch", "main", CLONE_URL, CVELIST_DIR],
        )
        if result.returncode != 0:
            print("ERROR: git clone failed. Check network connectivity and retry.")
            sys.exit(1)
        print("Clone complete.\n")
        return True
    else:
        print("Pulling latest updates from CVEProject/cvelistV5...")
        result = subprocess.run(
            ["git", "-C", CVELIST_DIR, "pull", "--ff-only", "--quiet"],
        )
        if result.returncode != 0:
            print("Warning: git pull had non-zero exit (may already be up to date).")
        return False


# ── CVE record parsing ───────────────────────────────────────────────────────

def parse_cve_file(filepath):
    """Parse one CVE v5 JSON file.
    Returns a rec dict for upsert, or None if the record should be skipped.
    REJECTED CVEs are skipped — they are withdrawn/invalid entries.
    """
    try:
        with open(filepath, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return None

    meta   = data.get("cveMetadata", {})
    cve_id = meta.get("cveId", "")
    if not cve_id.startswith("CVE-"):
        return None

    state = meta.get("state", "PUBLISHED")
    if state == "REJECTED":
        return None

    published     = meta.get("datePublished", "")
    last_modified = meta.get("dateUpdated") or published
    containers    = data.get("containers", {})
    cna           = containers.get("cna", {})

    # ── CWE extraction ──────────────────────────────────────────────────────
    cwes = []
    seen = set()

    # Priority 1: CNA (authoritative — the CNA owns the CVE record)
    for pt in cna.get("problemTypes", []):
        for desc in pt.get("descriptions", []):
            if desc.get("type") == "CWE":
                cid = desc.get("cweId", "").strip()
                if cid and cid not in seen and cid not in _NVD_PLACEHOLDERS:
                    cwes.append(cid)
                    seen.add(cid)

    # Priority 2: ADP containers (CISA-ADP Vulnrichment fills the NVD gap)
    for adp in containers.get("adp", []):
        for pt in adp.get("problemTypes", []):
            for desc in pt.get("descriptions", []):
                if desc.get("type") == "CWE":
                    cid = desc.get("cweId", "").strip()
                    if cid and cid not in seen and cid not in _NVD_PLACEHOLDERS:
                        cwes.append(cid)
                        seen.add(cid)

    # ── Description ─────────────────────────────────────────────────────────
    description = ""
    for d in cna.get("descriptions", []):
        if d.get("lang", "").startswith("en"):
            description = d.get("value", "")
            break

    # ── CVSS (from CNA metrics if present) ──────────────────────────────────
    cvss, severity = None, None
    for metric in cna.get("metrics", []):
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            if key in metric:
                m    = metric[key]
                cvss = m.get("baseScore")
                severity = m.get("baseSeverity", "") or None
                break
        if cvss is not None:
            break

    return {
        "id":           cve_id,
        "cwes":         cwes,
        "cvss":         cvss,
        "severity":     severity,
        "published":    published,
        "lastModified": last_modified,
        "description":  description,
        "vuln_status":  state,
        "cve_source":   "cvelist",
    }


# ── File iterators ───────────────────────────────────────────────────────────

def full_walk(cves_dir):
    """Walk every CVE JSON file under cves_dir, year by year."""
    for year_entry in sorted(os.scandir(cves_dir), key=lambda e: e.name):
        if not year_entry.is_dir() or not year_entry.name.isdigit():
            continue
        for prefix_entry in sorted(os.scandir(year_entry.path), key=lambda e: e.name):
            if not prefix_entry.is_dir():
                continue
            for file_entry in os.scandir(prefix_entry.path):
                if file_entry.name.startswith("CVE-") and file_entry.name.endswith(".json"):
                    yield file_entry.path


def delta_files(cves_dir, delta_path):
    """Yield file paths for CVEs listed in delta.json (new + updated only)."""
    try:
        with open(delta_path, encoding="utf-8") as f:
            delta = json.load(f)
    except Exception:
        print("Warning: could not read delta.json — falling back to full walk.")
        yield from full_walk(cves_dir)
        return

    changed = list(dict.fromkeys(delta.get("new", []) + delta.get("updated", [])))
    print(f"  Delta: {len(delta.get('new', []))} new, {len(delta.get('updated', []))} updated"
          f" ({len(changed)} distinct CVEs)")

    for cve_id in changed:
        parts = cve_id.split("-")
        if len(parts) != 3:
            continue
        year, seq = parts[1], parts[2]
        seq_i     = int(seq)
        prefix    = "0xxx" if seq_i < 1000 else f"{seq_i // 1000}xxx"
        path      = os.path.join(cves_dir, year, prefix, f"{cve_id}.json")
        if os.path.exists(path):
            yield path


# ── Core processor ───────────────────────────────────────────────────────────

def process_files(file_iter, engine, store):
    """Parse, resolve CWEs to compliance controls, and batch-upsert to DB.
    Returns (files_scanned, records_stored) tuple.
    """
    batch   = []
    scanned = 0
    stored  = 0
    t0      = time.time()

    for filepath in file_iter:
        scanned += 1
        rec = parse_cve_file(filepath)
        if rec is None:
            continue

        if rec["cwes"]:
            res = engine.resolve_cwes(rec["cwes"])
            rec["mapping"]         = res["mapping"]
            rec["mapped_count"]    = res["control_count"]
            rec["framework_count"] = res["framework_count"]
        else:
            rec["mapping"]         = {}
            rec["mapped_count"]    = 0
            rec["framework_count"] = 0

        batch.append(rec)
        stored += 1

        if len(batch) >= BATCH_SIZE:
            store.upsert_cve_batch(batch)
            batch.clear()

        if scanned % PRINT_EVERY == 0:
            elapsed = time.time() - t0
            rate    = stored / max(elapsed, 0.001)
            print(f"  scanned={scanned:>7}  stored={stored:>7}  {rate:.0f} CVE/s", end="\r")

    if batch:
        store.upsert_cve_batch(batch)

    elapsed = time.time() - t0
    rate    = stored / max(elapsed, 0.001)
    print(f"\n  scanned={scanned}  stored={stored}  ({rate:.0f} CVE/s, {elapsed/60:.1f} min)")
    return scanned, stored


# ── Entry point ──────────────────────────────────────────────────────────────

def main():
    force_full = "--full" in sys.argv
    cfg        = load_config()
    engine     = Engine()
    store      = Store(os.path.join(app_dir(), "appdata", "satark.db"))
    cves_dir   = os.path.join(CVELIST_DIR, "cves")
    delta_path = os.path.join(cves_dir, "delta.json")

    freshly_cloned = ensure_repo()
    already_done   = store.get_kv("cvelist_full_done") == "1"

    do_full = force_full or freshly_cloned or not already_done or not os.path.exists(delta_path)

    if do_full:
        print(f"Full walk of {cves_dir}")
        print("This processes ~280,000+ files — expect 20-60 minutes depending on hardware.\n")
        scanned, stored = process_files(full_walk(cves_dir), engine, store)
        store.set_kv("cvelist_full_done", "1")
    else:
        print(f"Incremental delta ingest from {delta_path}\n")
        scanned, stored = process_files(delta_files(cves_dir, delta_path), engine, store)

    total_in_db = store.count()
    print(f"\nDone. Upserted {stored:,} CVEs this run.  Total in DB: {total_in_db:,}")

    # Summary by source
    import sqlite3
    conn = sqlite3.connect(os.path.join(app_dir(), "appdata", "satark.db"))
    print("\nDB breakdown by cve_source:")
    for row in conn.execute("SELECT COALESCE(cve_source,'unknown') s, COUNT(*) n "
                            "FROM cve GROUP BY 1 ORDER BY 2 DESC"):
        print(f"  {row[0]}: {row[1]:,}")
    print("\nCWE coverage:")
    total   = conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
    has_cwe = conn.execute("SELECT COUNT(*) FROM cve WHERE cwes != '[]' AND cwes IS NOT NULL").fetchone()[0]
    print(f"  With CWE: {has_cwe:,} / {total:,} ({100*has_cwe/max(total,1):.1f}%)")
    conn.close()


if __name__ == "__main__":
    main()
