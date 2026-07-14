"""
Precise NIST OLIR provenance: only tags ISO mappings where the FULL
chain verifies: CWE → NIST 800-53 (from mapping_data FedRAMP) → OLIR → ISO 27001.

This ensures every provenance tag reflects an actual verifiable relationship,
not a coincidental control ID match.

Usage:
    python scripts/apply_olir_provenance.py
"""
import json, os, sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(BASE, "data")
MAPPING_PATH = os.path.join(DATA, "mapping_data.json")
PROV_PATH = os.path.join(DATA, "mapping_provenance.json")
OLIR_PATH = os.path.join(DATA, "mapping_sources",
                         "sp800-53r5-to-iso-27001-mapping-OLIR.xlsx")

OLIR_SOURCE = {
    "source": "nist_olir",
    "source_name": "NIST OLIR SP 800-53 Rev 5 → ISO/IEC 27001:2022",
    "source_url": "https://csrc.nist.gov/projects/olir",
    "confidence": 0.9,
    "notes": ""
}

PARTIAL_SOURCE = {
    "source": "nist_olir_partial",
    "source_name": "NIST OLIR (ISO verified; no CWE→NIST chain)",
    "source_url": "https://csrc.nist.gov/projects/olir",
    "confidence": 0.4,
    "notes": ""
}

def load_olir():
    """Parse OLIR xlsx. Returns {nist_control: {iso_control, ...}}."""
    import openpyxl
    wb = openpyxl.load_workbook(OLIR_PATH)
    olir = {}
    for sn in wb.sheetnames:
        if sn == "Definitions":
            continue
        ws = wb[sn]
        for i, row in enumerate(ws.iter_rows(values_only=True)):
            if i == 0:
                continue
            nist = str(row[0]).strip().upper() if row[0] else ""
            iso = str(row[3]).strip().upper() if len(row) > 3 and row[3] else ""
            if nist and iso and nist != "NONE":
                for ic in iso.replace(";", ",").split(","):
                    ic = ic.strip()
                    if ic:
                        olir.setdefault(nist, set()).add(ic)
    return olir

def load_mapping():
    with open(MAPPING_PATH, encoding="utf-8") as f:
        return json.load(f)

def load_provenance():
    with open(PROV_PATH, encoding="utf-8") as f:
        return json.load(f)

def save_provenance(prov):
    with open(PROV_PATH, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2, ensure_ascii=False)

def main():
    olir = load_olir()
    print(f"OLIR NIST→ISO pairs: {sum(len(v) for v in olir.values())} across {len(olir)} NIST controls")

    mapping = load_mapping()
    cwes = mapping.get("cwes", {})
    prov = load_provenance()
    print(f"Existing provenance entries: {len(prov)}")

    # Build: for each CWE, what NIST controls does it map to?
    cwe_nist = {}
    for cid, c in cwes.items():
        fedramp = c.get("mapping", {}).get("FedRAMP Low (NIST 800-53 r5)", [])
        if fedramp:
            cwe_nist[cid] = {r[0].strip().upper() for r in fedramp}

    updates_full = 0
    updates_partial = 0
    unchanged = 0

    for entry in prov:
        if entry["framework"] != "ISO 27001:2022":
            continue
        cid = entry["cwe"]
        iso_ctrl = entry["control"].strip().upper()

        # Full chain verification: CWE → NIST → OLIR → ISO
        chain_verified = False
        nist_controls = cwe_nist.get(cid, set())
        for nid in nist_controls:
            if nid in olir and iso_ctrl in olir[nid]:
                chain_verified = True
                break

        if chain_verified:
            entry["source"] = OLIR_SOURCE["source"]
            entry["source_name"] = OLIR_SOURCE["source_name"]
            entry["source_url"] = OLIR_SOURCE["source_url"]
            entry["confidence"] = OLIR_SOURCE["confidence"]
            matching_nist = [nid for nid in nist_controls
                            if nid in olir and iso_ctrl in olir[nid]]
            entry["notes"] = (f"Full chain verified: CWE-{cid} → "
                            f"{', '.join(matching_nist)} → ISO {iso_ctrl} "
                            f"via NIST OLIR crosswalk")
            updates_full += 1
        else:
            # ISO control exists in OLIR (attached to DIFFERENT NIST controls)?
            iso_exists = any(iso_ctrl in targets for targets in olir.values())
            if iso_exists:
                # Mark as partial: ISO is real, but chain from this CWE is unverified
                entry["source"] = "hand-curated"
                entry["source_name"] = "Hand-curated by Satark AI"
                entry["source_url"] = ""
                entry["confidence"] = None
                entry["notes"] = ("CWE→NIST→ISO chain unverified. "
                                f"ISO {iso_ctrl} exists in NIST OLIR crosswalk "
                                f"but paired with different NIST controls "
                                f"(not {', '.join(nist_controls) if nist_controls else 'none'})")
                updates_partial += 1
            else:
                unchanged += 1

    save_provenance(prov)
    print(f"\nFull chain verified (nist_olir):     {updates_full:>6} ({100*updates_full/max(len(prov),1):.2f}%)")
    print(f"Chain broken (kept hand-curated):    {updates_partial:>6} ({100*updates_partial/max(len(prov),1):.2f}%)")
    print(f"ISO control not in OLIR at all:      {unchanged:>6} ({100*unchanged/max(len(prov),1):.2f}%)")
    print(f"\nWritten to: {PROV_PATH}")

if __name__ == "__main__":
    main()
