#!/usr/bin/env python3
"""
Backfill EPSS scores for all CVEs in satark.db using the FIRST bulk CSV.

WHY BULK CSV INSTEAD OF THE API
--------------------------------
The EPSS API accepts 100 CVE IDs per request. Scoring 338k missing CVEs via
the API would require 3,381+ requests (~17 minutes minimum with rate-limit
sleeps). FIRST publishes a daily gzipped CSV of all ~341k scored CVEs at
epss.cyentia.com — a single 2.3MB download that covers the entire DB in one
pass.

WHAT IT UPDATES
---------------
  epss            REAL  — probability (0-1) of exploitation in next 30 days
  epss_percentile REAL  — rank among all ~340k scored CVEs (better for triage)

Only rows that already exist in cve table are updated; no new rows are created.
CVEs not in the EPSS dataset (too new or not yet scored) are left as NULL.

Usage:
    python scripts/backfill_epss.py
"""
import os, sys, gzip, io, csv, time, urllib.request, sqlite3

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from app import app_dir

EPSS_BULK_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
BATCH_SIZE    = 500
DB_PATH       = os.path.join(app_dir(), "appdata", "satark.db")


def download_epss() -> dict:
    """Download the bulk EPSS CSV and return {cve_id: (epss, percentile)}."""
    print("Downloading EPSS bulk CSV from epss.cyentia.com...")
    req = urllib.request.Request(
        EPSS_BULK_URL,
        headers={"User-Agent": "SatarkMapper/1.0"},
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        raw = r.read()
    print(f"  Downloaded {len(raw)/1_048_576:.1f} MB")

    scores = {}
    with gzip.open(io.BytesIO(raw)) as gz:
        reader = csv.reader(line.decode("utf-8") for line in gz)
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            if row[0] == "cve":          # header row
                continue
            cve_id = row[0].strip()
            try:
                epss       = float(row[1])
                percentile = float(row[2])
            except (IndexError, ValueError):
                continue
            scores[cve_id] = (epss, percentile)

    print(f"  Parsed {len(scores):,} EPSS scores")
    return scores


def apply_scores(scores: dict) -> tuple[int, int]:
    """Batch-UPDATE satark.db with EPSS scores.
    Returns (matched, skipped_not_in_db).
    """
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")

    # Pull all CVE IDs from DB into a set for fast membership check
    print("Loading CVE IDs from DB...")
    db_ids = {row[0] for row in conn.execute("SELECT id FROM cve")}
    print(f"  DB contains {len(db_ids):,} CVEs")

    matched   = 0
    skipped   = 0
    batch     = []
    t0        = time.time()

    for cve_id, (epss, percentile) in scores.items():
        if cve_id not in db_ids:
            skipped += 1
            continue
        batch.append((epss, percentile, cve_id))
        matched += 1

        if len(batch) >= BATCH_SIZE:
            conn.executemany(
                "UPDATE cve SET epss=?, epss_percentile=? WHERE id=?",
                batch,
            )
            conn.commit()
            batch.clear()
            elapsed = time.time() - t0
            rate    = matched / max(elapsed, 0.001)
            print(f"  updated={matched:>7,}  {rate:.0f} CVE/s", end="\r")

    if batch:
        conn.executemany(
            "UPDATE cve SET epss=?, epss_percentile=? WHERE id=?",
            batch,
        )
        conn.commit()

    conn.close()
    elapsed = time.time() - t0
    print(f"\n  Finished in {elapsed:.1f}s  ({matched/max(elapsed,0.001):.0f} CVE/s)")
    return matched, skipped


def report(matched: int, skipped: int):
    conn = sqlite3.connect(DB_PATH)
    total     = conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
    has_epss  = conn.execute(
        "SELECT COUNT(*) FROM cve WHERE epss IS NOT NULL"
    ).fetchone()[0]
    conn.close()

    print(f"\n{'='*50}")
    print(f"EPSS backfill complete")
    print(f"  Scores in bulk CSV:   {matched + skipped:>10,}")
    print(f"  Matched to DB rows:   {matched:>10,}")
    print(f"  Not in DB (skipped):  {skipped:>10,}")
    print(f"  CVEs with EPSS now:   {has_epss:>10,} / {total:,}  "
          f"({100*has_epss/max(total,1):.1f}%)")
    print(f"  Still without EPSS:   {total - has_epss:>10,}  "
          f"(CVEs too new to be scored by FIRST)")
    print(f"{'='*50}")


def main():
    scores          = download_epss()
    matched, skipped = apply_scores(scores)
    report(matched, skipped)


if __name__ == "__main__":
    main()
