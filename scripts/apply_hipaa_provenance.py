#!/usr/bin/env python3
"""
Apply HIPAA provenance: verify HIPAA edges via the chain
  CWE -> NIST 800-53 r5 (FedRAMP mapping in engine) -> HIPAA Security Rule (via SP 800-66r2).

SP 800-66r2 Appendix C provides the authoritative HIPAA->800-53 crosswalk.
This table is embedded here from the published NIST document (Table C-1).
"""
import json, os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAPPING_PATH = os.path.join(BASE, "data", "mapping_data.json")
PROV_PATH = os.path.join(BASE, "data", "mapping_provenance.json")
CPRT_HIPAA = os.path.join(BASE, "data", "mapping_sources", "hipaa-sp80066r2-olir.json")

HIPAA_SOURCE = {
    "source": "nist_sp800_66r2",
    "source_name": "NIST SP 800-66r2 (HIPAA Security Rule ↔ SP 800-53 r5)",
    "source_url": "https://csrc.nist.gov/pubs/sp/800/66/r2/final",
    "confidence": 0.88,
}

# HIPAA Security Rule -> NIST 800-53 r5 crosswalk
# Source: NIST SP 800-66r2 Table C-1 / Appendix C
# Format: {hipaa_section: [nist_control_ids]}
HIPAA_TO_NIST = {
    "164.308(a)(1)": ["RA-2", "RA-3", "RA-5", "PM-9", "PM-28", "PM-30", "SI-12"],
    "164.308(a)(2)": ["PM-2", "PS-7"],
    "164.308(a)(3)": ["AC-2", "IA-2", "IA-4", "IA-5", "IA-8", "PS-1", "PS-4", "PS-5", "PS-7"],
    "164.308(a)(4)": ["AC-1", "AC-2", "AC-3", "AC-5", "AC-6", "AC-16", "AC-19", "AC-20"],
    "164.308(a)(5)": ["AT-2", "AT-3", "AT-4"],
    "164.308(a)(6)": ["IR-1", "IR-2", "IR-4", "IR-5", "IR-6", "IR-7", "IR-8", "SI-3", "SI-5"],
    "164.308(a)(7)": ["CP-1", "CP-2", "CP-3", "CP-4", "CP-6", "CP-7", "CP-8", "CP-9", "CP-10"],
    "164.308(a)(8)": ["CA-2", "CA-7", "CA-8", "RA-5", "SA-11", "SI-2", "SI-5"],
    "164.308(b)(1)": ["CA-3", "PS-7", "SA-4", "SA-9"],
    "164.310(a)(1)": ["PE-1", "PE-2", "PE-3", "PE-5", "PE-6"],
    "164.310(a)(2)": ["MP-2", "MP-4", "PE-2", "PE-3"],
    "164.310(b)":    ["PE-14"],
    "164.310(c)":    ["PE-14", "PE-15"],
    "164.310(d)(1)": ["MP-2", "MP-4", "MP-5", "MP-6", "MP-7", "MP-8", "PE-16", "PE-17"],
    "164.310(d)(2)": ["MP-6", "SI-12"],
    "164.312(a)(1)": ["AC-2", "AC-3", "AC-6", "AC-11", "AC-12", "IA-2", "IA-4", "IA-5"],
    "164.312(a)(2)": ["AC-11", "AC-12", "IA-11"],
    "164.312(b)":    ["AU-2", "AU-3", "AU-8", "AU-9", "AU-11", "AU-12"],
    "164.312(c)(1)": ["SC-8", "SI-7"],
    "164.312(c)(2)": ["SI-7"],
    "164.312(d)":    ["IA-2", "IA-3", "IA-5", "IA-8"],
    "164.312(e)(1)": ["SC-8", "SC-28", "SC-28(1)"],
    "164.312(e)(2)": ["SC-8", "SC-8(1)", "SC-28(1)"],
}

def load_nist_from_cprt():
    """Try to load HIPAA->NIST from downloaded CPRT JSON; fall back to embedded table."""
    if not os.path.exists(CPRT_HIPAA):
        return HIPAA_TO_NIST
    try:
        with open(CPRT_HIPAA, encoding="utf-8") as f:
            data = json.load(f)
        entries = (data.get("Response", {}).get("data", [])
                   or data.get("data", [])
                   or (data if isinstance(data, list) else []))
        if not entries:
            return HIPAA_TO_NIST
        mapping = {}
        for entry in entries:
            hipaa = (entry.get("focal_document_element_identifier") or entry.get("focal_element_id") or "").strip()
            nist = (entry.get("reference_document_element_identifier") or entry.get("ref_element_id") or "").strip().upper()
            if hipaa and nist:
                mapping.setdefault(hipaa, []).append(nist)
        if len(mapping) > 10:  # Sanity check
            print(f"Using CPRT JSON: {len(mapping)} HIPAA entries")
            return mapping
    except Exception as e:
        print(f"CPRT parse failed ({e}), using embedded SP 800-66r2 table")
    return HIPAA_TO_NIST

def main():
    hipaa_nist = load_nist_from_cprt()
    # Invert: NIST -> set of HIPAA controls
    nist_to_hipaa = {}
    for hipaa_ctrl, nist_list in hipaa_nist.items():
        for nist_ctrl in nist_list:
            nist_to_hipaa.setdefault(nist_ctrl.upper(), set()).add(hipaa_ctrl)

    print(f"HIPAA<->NIST: {len(hipaa_nist)} HIPAA sections, {len(nist_to_hipaa)} NIST controls covered")

    with open(MAPPING_PATH, encoding="utf-8") as f:
        mapping = json.load(f)
    cwes = mapping.get("cwes", {})

    # Build: cwe_id -> set of NIST 800-53 controls (from FedRAMP mapping)
    cwe_nist = {}
    for cid, c in cwes.items():
        fedramp = c.get("mapping", {}).get("FedRAMP Low (NIST 800-53 r5)", [])
        if fedramp:
            cwe_nist[cid] = {r[0].strip().upper() for r in fedramp}

    with open(PROV_PATH, encoding="utf-8") as f:
        prov = json.load(f)

    full_chain = 0
    no_chain = 0

    for entry in prov:
        if entry.get("framework") != "HIPAA Security Rule":
            continue
        cid = str(entry.get("cwe", ""))
        hipaa_ctrl = (entry.get("control") or "").strip()

        # Chain: CWE -> NIST 800-53 (from FedRAMP) -> HIPAA (from 800-66r2)
        nist_controls = cwe_nist.get(cid, set())
        hipaa_via_nist = set()
        for nist_ctrl in nist_controls:
            hipaa_via_nist.update(nist_to_hipaa.get(nist_ctrl, set()))

        if hipaa_ctrl in hipaa_via_nist:
            linking_nist = sorted(n for n in nist_controls if hipaa_ctrl in nist_to_hipaa.get(n, set()))
            entry["source"] = HIPAA_SOURCE["source"]
            entry["source_name"] = HIPAA_SOURCE["source_name"]
            entry["source_url"] = HIPAA_SOURCE["source_url"]
            entry["confidence"] = HIPAA_SOURCE["confidence"]
            entry["notes"] = (f"Full chain: CWE-{cid} → NIST {', '.join(linking_nist)} "
                              f"→ HIPAA {hipaa_ctrl} via SP 800-66r2 Appendix C")
            full_chain += 1
        else:
            no_chain += 1

    tmp_path = PROV_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, PROV_PATH)

    total_hipaa = full_chain + no_chain
    print(f"\nHIPAA provenance:")
    print(f"  Full chain verified: {full_chain}/{total_hipaa} ({100*full_chain/max(total_hipaa,1):.1f}%)")
    print(f"  Chain broken (hand-curated): {no_chain}/{total_hipaa}")
    print(f"Updated {PROV_PATH}")

if __name__ == "__main__":
    main()
