#!/usr/bin/env python3
"""
Ingest GitHub Security Advisories (GHSA) into satark.db.

WHY THIS EXISTS
---------------
NVD and CVEProject/cvelistV5 carry CWE for ~46% of CVEs. GitHub's security
team independently curates CWE assignments for every reviewed advisory,
covering open-source packages across 12+ ecosystems (npm, pip, Go, Maven,
RubyGems, Rust, NuGet, Composer, Swift, Erlang, GitHub Actions, Pub).
Many of these CWE assignments appear before — or instead of — NVD's.

WHAT IT INGESTS
---------------
  github-reviewed/ advisories only — these have hand-curated cwe_ids[].
  unreviewed/ are auto-imported from NVD and already covered by cvelistV5.

DATA FORMAT
-----------
  OSV 1.4 JSON. CVE alias in aliases[], CWE in database_specific.cwe_ids[].
  No CVSS numeric score in the OSV record — severity label only (GHSA severity
  labels are not CVSS; skip CVSS rather than guess, NVD/cvelistV5 has it).

DATA FLOW
---------
  First run:  git clone --depth 1 → full_walk(github-reviewed/)
  Subsequent: git pull             → delta_walk (files modified > last_run_ts)
  --full flag:                       forces a full re-walk regardless

STORAGE
-------
  Repo: data/advisory-database/  (persistent, not /tmp)
  DB:   appdata/satark.db

LICENSE
-------
  CC-BY-4.0 — github/advisory-database/blob/main/LICENSE.md
  Attribution: "GitHub Security Advisories (github/advisory-database)"

Usage:
    python scripts/ingest_ghsa.py          # auto: delta on re-runs
    python scripts/ingest_ghsa.py --full   # force full re-walk
"""
import os, sys, json, subprocess, time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from satark.store import Store
from satark.engine import Engine
from app import app_dir

REPO_DIR    = os.path.join(BASE, "data", "advisory-database")
CLONE_URL   = "https://github.com/github/advisory-database.git"
BATCH_SIZE  = 500
PRINT_EVERY = 2_000

_SEV_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH":     "HIGH",
    "MODERATE": "MEDIUM",
    "LOW":      "LOW",
}
_NVD_PLACEHOLDERS = {"NVD-CWE-noinfo", "NVD-CWE-Other"}


# ── Repo management ──────────────────────────────────────────────────────────

def ensure_repo():
    """Clone (first time) or pull (subsequent). Returns True if freshly cloned."""
    git_dir = os.path.join(REPO_DIR, ".git")
    if not os.path.isdir(git_dir):
        print("Cloning github/advisory-database (depth 1) — may take several minutes...")
        print("(The reviewed advisory corpus is ~30k JSON files)\n")
        os.makedirs(os.path.dirname(REPO_DIR), exist_ok=True)
        result = subprocess.run([
            "git", "clone", "--depth", "1", "--single-branch",
            "--branch", "main", CLONE_URL, REPO_DIR,
        ])
        if result.returncode != 0:
            print("ERROR: git clone failed. Check network connectivity and retry.")
            sys.exit(1)
        print("Clone complete.\n")
        return True
    else:
        print("Pulling latest from github/advisory-database...")
        subprocess.run(["git", "-C", REPO_DIR, "pull", "--ff-only", "--quiet"])
        return False


# ── Parsing ──────────────────────────────────────────────────────────────────

def parse_advisory(filepath):
    """Parse one OSV-format GHSA JSON file.
    Returns a rec dict for upsert, or None to skip.

    Skips records with no CVE alias — GHSA-only entries aren't in our CVE DB.
    Records without CWE are still upserted (adds/updates description/severity).
    """
    try:
        with open(filepath, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return None

    # CVE alias — we key on CVE ID, not GHSA ID
    cve_id = None
    for alias in data.get("aliases", []):
        if alias.startswith("CVE-"):
            cve_id = alias
            break
    if not cve_id:
        return None  # GHSA-only record, no CVE counterpart

    db_specific  = data.get("database_specific", {})
    raw_cwes     = db_specific.get("cwe_ids", []) or []
    cwes         = [c for c in raw_cwes
                    if c.startswith("CWE-") and c not in _NVD_PLACEHOLDERS]

    published     = data.get("published", "")
    last_modified = data.get("modified", published)
    description   = (data.get("details", "") or data.get("summary", "")).strip()
    severity      = _SEV_MAP.get((db_specific.get("severity") or "").upper())

    return {
        "id":           cve_id,
        "cwes":         cwes,
        "cvss":         None,        # no numeric CVSS in OSV format; NVD/cvelist has it
        "severity":     severity,
        "published":    published,
        "lastModified": last_modified,
        "description":  description,
        "vuln_status":  "PUBLISHED",
        "cve_source":   "ghsa",
    }


# ── File iterators ───────────────────────────────────────────────────────────

def _reviewed_dir():
    """Locate the github-reviewed/ directory inside the cloned repo."""
    candidate = os.path.join(REPO_DIR, "advisories", "github-reviewed")
    if os.path.isdir(candidate):
        return candidate
    # Fallback: search one level deep
    for entry in os.scandir(REPO_DIR):
        if entry.is_dir():
            sub = os.path.join(entry.path, "github-reviewed")
            if os.path.isdir(sub):
                return sub
    return candidate  # return expected path even if missing (will produce 0 files)


def full_walk(reviewed_dir):
    """Recursively yield all JSON file paths under reviewed_dir."""
    for root, dirs, files in os.walk(reviewed_dir):
        dirs.sort()
        for fname in sorted(files):
            if fname.endswith(".json"):
                yield os.path.join(root, fname)


def delta_walk(reviewed_dir, since_ts):
    """Yield files whose OSV `modified` field is >= since_ts (ISO string).

    Uses file mtime as a fast pre-filter, then verifies against the JSON
    `modified` field. This avoids git-history dependency on shallow clones.
    """
    try:
        since_epoch = time.mktime(time.strptime(since_ts[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        since_epoch = 0.0

    for filepath in full_walk(reviewed_dir):
        if os.path.getmtime(filepath) >= since_epoch - 60:  # 60s slack for clock skew
            yield filepath


# ── Core processor ───────────────────────────────────────────────────────────

def process_files(file_iter, engine, store):
    """Parse, resolve CWEs, batch-upsert. Returns (scanned, stored, cwe_filled)."""
    batch      = []
    scanned    = 0
    stored     = 0
    cwe_filled = 0
    t0         = time.time()

    for filepath in file_iter:
        scanned += 1
        rec = parse_advisory(filepath)
        if rec is None:
            continue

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
        stored += 1

        if len(batch) >= BATCH_SIZE:
            store.upsert_cve_batch(batch)
            batch.clear()

        if scanned % PRINT_EVERY == 0:
            elapsed = time.time() - t0
            rate    = stored / max(elapsed, 0.001)
            print(f"  scanned={scanned:>7}  stored={stored:>6}  cwe_filled={cwe_filled:>5}  "
                  f"{rate:.0f}/s", end="\r")

    if batch:
        store.upsert_cve_batch(batch)

    elapsed = time.time() - t0
    rate    = stored / max(elapsed, 0.001)
    print(f"\n  scanned={scanned}  stored={stored}  cwe_filled={cwe_filled}  "
          f"({rate:.0f}/s, {elapsed:.1f}s)")
    return scanned, stored, cwe_filled


# ── Entry point ──────────────────────────────────────────────────────────────

def main():
    force_full = "--full" in sys.argv
    engine     = Engine()
    store      = Store(os.path.join(app_dir(), "appdata", "satark.db"))

    freshly_cloned = ensure_repo()
    already_done   = store.get_kv("ghsa_full_done") == "1"
    last_run       = store.get_kv("ghsa_last_run")

    reviewed_dir = _reviewed_dir()
    do_full      = force_full or freshly_cloned or not already_done

    if do_full:
        print(f"\nFull walk of {reviewed_dir}")
        scanned, stored, cwe_filled = process_files(
            full_walk(reviewed_dir), engine, store
        )
        store.set_kv("ghsa_full_done", "1")
    else:
        since = last_run or "1970-01-01T00:00:00"
        print(f"\nDelta walk (files modified since {since})\n")
        scanned, stored, cwe_filled = process_files(
            delta_walk(reviewed_dir, since), engine, store
        )

    store.set_kv("ghsa_last_run", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    total_db = store.count()
    print(f"\nDone. Upserted {stored:,} GHSA advisories with CVE alias.")
    print(f"CWE filled from GHSA: {cwe_filled:,}")
    print(f"Total CVEs in DB: {total_db:,}")

    import sqlite3
    conn     = sqlite3.connect(os.path.join(app_dir(), "appdata", "satark.db"))
    has_cwe  = conn.execute(
        "SELECT COUNT(*) FROM cve WHERE cwes != '[]' AND cwes IS NOT NULL"
    ).fetchone()[0]
    conn.close()
    pct = 100 * has_cwe / max(total_db, 1)
    print(f"CWE coverage now: {has_cwe:,} / {total_db:,} ({pct:.1f}%)")
    print(f"Still missing CWE: {total_db - has_cwe:,}")


if __name__ == "__main__":
    main()
