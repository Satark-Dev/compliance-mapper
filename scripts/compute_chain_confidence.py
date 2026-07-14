#!/usr/bin/env python3
"""
Compute per-edge chain confidence and add chain_legs metadata to
mapping_provenance.json. Chain confidence = product of each leg's confidence.
"""
import json, os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROV_PATH = os.path.join(BASE, "data", "mapping_provenance.json")
MAPPING_PATH = os.path.join(BASE, "data", "mapping_data.json")

SOURCE_CONFIDENCE = {
    "two_source_verified":  0.92,
    "nist_olir":            0.90,
    "nist_sp800_66r2":      0.88,
    "asvs_4.0.3":           0.85,
    "heimdall":             0.80,
    "scf_unofficial":       0.45,
    "hand-curated":         0.20,
    "nist_olir_partial":    0.40,
}

NIST_BRIDGED = {
    "ISO 27001:2022":              ("nist_olir", 0.90),
    "HIPAA Security Rule":         ("nist_sp800_66r2", 0.88),
    "NIST CSF v2.0":               ("nist_olir", 0.90),
    "FedRAMP Low (NIST 800-53 r5)": ("direct", 1.00),
}

def get_leg_confidence(source):
    return SOURCE_CONFIDENCE.get(source, 0.20)

def build_chain_legs(entry, cwe_nist):
    cid = str(entry.get("cwe", ""))
    fw = entry.get("framework", "")
    source = entry.get("source", "hand-curated")
    conf = entry.get("confidence")
    conf = conf if conf is not None else get_leg_confidence(source)

    legs = []

    legs.append({
        "step": f"CWE-{cid} identification",
        "source": source,
        "confidence": conf,
    })

    if fw in NIST_BRIDGED and NIST_BRIDGED[fw][0] != "direct":
        bridge_src, bridge_conf = NIST_BRIDGED[fw]
        has_nist = bool(cwe_nist.get(cid))
        if has_nist:
            legs.append({
                "step": "NIST 800-53 r5 bridge",
                "source": bridge_src,
                "confidence": bridge_conf,
            })
        else:
            legs.append({
                "step": "NIST 800-53 r5 bridge (no mapping found)",
                "source": "hand-curated",
                "confidence": 0.20,
            })

    chain_confidence = 1.0
    for leg in legs:
        chain_confidence *= leg["confidence"]
    chain_confidence = round(chain_confidence, 4)

    weakest = min(legs, key=lambda l: l["confidence"])
    return legs, chain_confidence, weakest["source"]

def main():
    with open(MAPPING_PATH, encoding="utf-8") as f:
        mapping = json.load(f)
    cwes = mapping.get("cwes", {})

    cwe_nist = {}
    for cid, c in cwes.items():
        fedramp = c.get("mapping", {}).get("FedRAMP Low (NIST 800-53 r5)", [])
        if fedramp:
            cwe_nist[cid] = {r[0].upper() for r in fedramp}

    with open(PROV_PATH, encoding="utf-8") as f:
        prov = json.load(f)

    conf_buckets = {">=0.8": 0, "0.5-0.8": 0, "0.2-0.5": 0, "<0.2": 0}

    for entry in prov:
        legs, chain_conf, weakest_src = build_chain_legs(entry, cwe_nist)
        entry["chain_confidence"] = chain_conf
        entry["chain_legs"] = legs
        entry["weakest_leg_source"] = weakest_src

        if chain_conf >= 0.8:   conf_buckets[">=0.8"] += 1
        elif chain_conf >= 0.5: conf_buckets["0.5-0.8"] += 1
        elif chain_conf >= 0.2: conf_buckets["0.2-0.5"] += 1
        else:                   conf_buckets["<0.2"] += 1

    tmp_path = PROV_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, PROV_PATH)

    print(f"Computed chain confidence for {len(prov)} entries")
    print("Chain confidence distribution:")
    for bucket, cnt in conf_buckets.items():
        print(f"  {bucket}: {cnt} ({100*cnt/max(len(prov),1):.1f}%)")

if __name__ == "__main__":
    main()
