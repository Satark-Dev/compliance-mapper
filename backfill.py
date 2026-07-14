"""
One-time full backfill: walk the ENTIRE NVD CVE set, resolve each CVE's CWE(s)
to compliance controls, and store in the same SQLite database the app uses.

Resumable: progress is saved after every page, so you can stop/restart (or
recover from a rate-limit stall) and it continues where it left off.

After this completes once, the app's background poller keeps the DB current
with daily incremental ("modified since") updates -- no need to re-run backfill.

Usage:
    python backfill.py                # full historical backfill (resumable)
    python backfill.py --reset        # start over from index 0
    python backfill.py --store-mapped-only   # skip CVEs that have no mappable CWE
"""
import os, sys, time, json
from satark.engine import Engine
from satark.nvd_client import NVDClient
from satark.store import Store
from satark import enrich
from app import app_dir, load_config

def main():
    reset = "--reset" in sys.argv
    mapped_only = "--store-mapped-only" in sys.argv
    cfg = load_config()
    engine = Engine()
    store = Store(os.path.join(app_dir(), "appdata", "satark.db"))
    nvd = NVDClient(api_key=cfg.get("nvd_api_key"))

    if reset:
        store.set_kv("backfill_index", "0")

    kev = enrich.fetch_kev() if cfg.get("enable_kev_epss") else {}
    print(f"CISA KEV entries loaded: {len(kev)}")

    per = 2000
    start = int(store.get_kv("backfill_index", "0") or 0)
    total = None
    stored = mappable = 0
    t0 = time.time()
    print(f"Resuming from index {start} "
          f"(rate limit: {'API key set ~50/30s' if nvd.api_key else 'NO key ~5/30s, slow'})\n")

    while True:
        try:
            recs, total = nvd.get_page(start, per)
        except Exception as e:
            print(f"  page {start} failed: {e} -- retrying in 30s")
            time.sleep(30); continue
        if not recs:
            break
        for rec in recs:
            res = engine.resolve_cwes(rec["cwes"])
            if mapped_only and res["control_count"] == 0:
                continue
            if res["control_count"] > 0:
                mappable += 1
            rec.update({"mapping": res["mapping"], "mapped_count": res["control_count"],
                        "framework_count": res["framework_count"],
                        "epss": None, "cve_source": "nvd"})
            store.upsert_cve(rec); stored += 1
        start += per
        store.set_kv("backfill_index", str(start))
        done = min(start, total or start)
        rate = stored / max(1, time.time() - t0)
        eta = (total - done) / max(1, rate) if total else 0
        print(f"  {done:>7}/{total or '?'}  stored={stored}  mappable={mappable}  "
              f"({rate:.0f} cve/s, ETA {eta/60:.0f} min)")
        if total and start >= total:
            break

    store.set_kv("backfill_done", "1")
    print(f"\nBackfill complete. Stored {stored} CVEs "
          f"({mappable} with a mappable CWE) in {(time.time()-t0)/60:.1f} min.")
    if kev:
        print(f"Applying KEV flags for {len(kev)} entries...")
        matched = store.update_kev_full(kev)
        print(f"KEV: {matched} CVEs in DB flagged as known-exploited.")
    print("The app's poller will now keep this current with daily incremental updates.")

if __name__ == "__main__":
    main()
