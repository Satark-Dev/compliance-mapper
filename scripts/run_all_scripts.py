#!/usr/bin/env python3
"""
Run all data loading and provenance scripts in dependency order.

Ordering notes (corrected from the original plan draft):

  scripts/annotate_provenance.py REBUILDS data/mapping_provenance.json
  FROM SCRATCH (provenance = []; json.dump(...) overwrites the whole file).
  It must therefore run BEFORE any of the incremental enrichment scripts
  (load_asvs, apply_hipaa_provenance, apply_olir_provenance, load_scf,
  compute_chain_confidence), which all load the existing
  mapping_provenance.json, upgrade specific entries in place, and save
  back. Running annotate_provenance.py after those scripts would wipe out
  their annotations (asvs_4.0.3, two_source_verified, nist_sp800_66r2,
  nist_olir, scf_unofficial, chain_confidence) and reset everything to
  heimdall/hand-curated.

  compute_chain_confidence.py must run LAST among the provenance scripts
  since it reads the `source`/`confidence` fields set by all the others
  to compute transitive chain confidence.

  load_authoritative_mappings.py populates the authoritative_mapping DB
  table from the final mapping_provenance.json, so it runs last overall.
"""
import subprocess, sys, os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def run(script, description=""):
    label = description or script
    print(f"\n{'='*60}")
    print(f"Running: {label}")
    print('='*60)
    result = subprocess.run(
        [sys.executable, os.path.join(BASE, script)],
        capture_output=False,
        text=True
    )
    if result.returncode != 0:
        print(f"FAILED: {label}")
        sys.exit(1)
    print(f"OK: {label}")

def main():
    # Phase 1: DB structure and framework data
    run("scripts/fix_framework_controls.py",    "Fix control table + framework metadata")

    # Phase 2: CWE data quality
    run("scripts/download_cwe_xml.py",          "Download CWE 4.20 XML + mapping_usage flags")

    # Phase 3: Build baseline provenance from scratch (heimdall/hand-curated).
    # MUST run before all incremental enrichment scripts below, since this
    # script overwrites mapping_provenance.json entirely.
    run("scripts/annotate_provenance.py",       "Annotate all edges (heimdall cross-check, baseline rebuild)")

    # Phase 4: Authoritative CWE bridge - upgrades baseline entries to
    # asvs_4.0.3 / two_source_verified
    run("scripts/load_asvs.py",                 "Integrate OWASP ASVS 4.0.3")

    # Phase 5: Download NIST CPRT crosswalks (informational only; does not
    # touch mapping_provenance.json)
    run("scripts/download_nist_cprt.py",        "Download NIST CPRT (CSF 2.0 + HIPAA OLIR)")

    # Phase 6: Apply HIPAA -> NIST 800-53 chain, upgrades HIPAA entries to
    # nist_sp800_66r2
    run("scripts/apply_hipaa_provenance.py",    "Apply HIPAA -> NIST 800-53 chain")

    # Phase 7: NIST OLIR ISO 27001 chain, upgrades entries to nist_olir
    run("scripts/apply_olir_provenance.py",     "Apply NIST OLIR ISO 27001 chain")

    # Phase 8: SCF for GDPR/CE/DPDP/PCI, upgrades entries to scf_unofficial
    run("scripts/load_scf.py",                  "SCF unofficial crosswalk (GDPR/CE/DPDP/PCI)")

    # Phase 9: Transitive chain confidence - must run LAST among provenance
    # scripts since it reads source/confidence set by all the above
    run("scripts/compute_chain_confidence.py",  "Compute transitive chain confidence")

    # Phase 10: Populate authoritative_mapping table from final provenance
    run("scripts/load_authoritative_mappings.py", "Populate authoritative_mapping table")

    print("\n" + "="*60)
    print("All scripts complete. Running summary...")
    subprocess.run([sys.executable, "-c", """
import json, sqlite3
conn = sqlite3.connect('appdata/satark.db')
print('\\nDB Table Counts:')
for t in ['cwe_weakness','cwe_taxonomy_mapping','framework','control','authoritative_mapping']:
    n = conn.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0]
    print(f'  {t}: {n}')
conn.close()

with open('data/mapping_provenance.json') as f: p=json.load(f)
sources = {}
for e in p:
    s=e.get('source','?')
    sources[s]=sources.get(s,0)+1
print('\\nProvenance Sources:')
for s,n in sorted(sources.items(),key=lambda x:-x[1]):
    print(f'  {s}: {n}')

avg_cc = sum(e.get('chain_confidence') or 0 for e in p) / len(p)
print(f'\\nAverage chain_confidence: {avg_cc:.3f}')
"""], cwd=BASE)

if __name__ == "__main__":
    main()
