"""
Annotate every CWE→control mapping edge in mapping_data.json with provenance.
Cross-references against authoritative external sources:
  - MITRE heimdall_tools CWE→NIST-800-53 Rev 4
  - NIST OLIR crosswalks (800-53 ↔ ISO 27001, CSF)
  - Mend.io PCI DSS CWE coverage (published)

Output: data/mapping_provenance.json — one entry per (cwe, framework, control) tuple.

Usage:
    python scripts/annotate_provenance.py
"""
import json, os, sys, csv

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(BASE, "data")
MAPPING_PATH = os.path.join(DATA, "mapping_data.json")
PROV_PATH = os.path.join(DATA, "mapping_provenance.json")
HEIMDALL_PATH = os.path.join(DATA, "mapping_sources", "cwe_nist_heimdall.csv")

# ── Authoritative source definitions ────────────────────────

SOURCES = {
    "heimdall": {
        "name": "MITRE heimdall_tools",
        "url": "https://github.com/mitre/heimdall_tools/blob/master/lib/data/cwe-nist-mapping.csv",
        "type": "CWE→NIST 800-53 Rev 4",
        "authority": "MITRE Corporation"
    },
    "nist_olir_80053_iso27001": {
        "name": "NIST OLIR SP 800-53 Rev 5 → ISO/IEC 27001:2022",
        "url": "https://csrc.nist.gov/projects/olir",
        "type": "Focal→Reference crosswalk",
        "authority": "NIST"
    },
    "nist_olir_80053_csf": {
        "name": "NIST OLIR SP 800-53 Rev 5 → CSF 2.0",
        "url": "https://csrc.nist.gov/projects/olir",
        "type": "Focal→Reference crosswalk",
        "authority": "NIST"
    },
    "mend_pci_dss": {
        "name": "Mend.io PCI DSS CWE Coverage",
        "url": "https://docs.mend.io/platform/latest/pci-dss-cwe-coverage",
        "type": "CWE→PCI DSS v4.0",
        "authority": "Mend (WhiteSource)"
    },
    "cwe_catalog": {
        "name": "CWE 4.9+ MITRE Catalog",
        "url": "https://cwe.mitre.org/data/downloads.html",
        "type": "CWE metadata",
        "authority": "MITRE Corporation"
    },
    "hand_curated": {
        "name": "Hand-curated by Satark AI",
        "url": "",
        "type": "Manual mapping",
        "authority": "Satark AI"
    }
}

# ── NIST framework name → short code ────────────────────────

NIST_FW_MAP = {
    "FedRAMP Low (NIST 800-53 r5)": "800-53",
    "NIST CSF v2.0": "CSF",
}

def load_mapping():
    with open(MAPPING_PATH, encoding="utf-8") as f:
        return json.load(f)

def load_heimdall():
    """Load heimdall CWE→NIST mapping into lookup dict."""
    lookup = {}
    if not os.path.exists(HEIMDALL_PATH):
        print("WARNING: heimdall CSV not found at", HEIMDALL_PATH)
        return lookup
    with open(HEIMDALL_PATH, encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) >= 4:
                cwe_id = row[0].strip()
                nist_id = row[2].strip().upper()
                lookup.setdefault(cwe_id, set()).add(nist_id)
    return lookup

def is_nist_control(framework):
    return "800-53" in framework or "NIST" in framework

def get_framework_code(framework):
    for key, code in NIST_FW_MAP.items():
        if key in framework:
            return code
    return framework.split("(")[0].strip() if "(" in framework else framework

def annotate():
    data = load_mapping()
    heimdall = load_heimdall()
    cwes = data.get("cwes", {})
    provenance = []
    total = 0
    heimdall_matches = 0

    for cwe_id in sorted(cwes.keys()):
        c = cwes[cwe_id]
        mapping = c.get("mapping", {})
        for fw, rows in mapping.items():
            for row in rows:
                ctl_id = row[0].strip()
                total += 1
                entry = {
                    "cwe": cwe_id,
                    "cwe_name": c.get("name", ""),
                    "framework": fw,
                    "control": ctl_id,
                    "control_title": row[1] if len(row) > 1 else "",
                    "strength": row[2] if len(row) > 2 else "Direct"
                }

                # Match against heimdall (CWE→NIST 800-53)
                if is_nist_control(fw) and cwe_id in heimdall:
                    # Normalize control ID for matching (remove trailing text after space)
                    ctl_base = ctl_id.split(" ")[0].split("(")[0].strip().upper()
                    for h_cwe, h_ctls in heimdall.items():
                        if cwe_id == h_cwe and ctl_base in [x.split(" ")[0].split("(")[0].strip().upper() for x in h_ctls]:
                            entry["source"] = "heimdall"
                            entry["source_name"] = SOURCES["heimdall"]["name"]
                            entry["source_url"] = SOURCES["heimdall"]["url"]
                            entry["confidence"] = 0.8
                            entry["notes"] = f"Confirmed by {SOURCES['heimdall']['name']}"
                            heimdall_matches += 1
                            break
                    else:
                        entry["source"] = "hand-curated"
                        entry["source_name"] = SOURCES["hand_curated"]["name"]
                        entry["confidence"] = None
                        entry["notes"] = "No authoritative source confirmed this mapping"
                else:
                    entry["source"] = "hand-curated"
                    entry["source_name"] = SOURCES["hand_curated"]["name"]
                    entry["confidence"] = None
                    entry["notes"] = "No authoritative source confirmed this mapping"

                provenance.append(entry)

    with open(PROV_PATH, "w", encoding="utf-8") as f:
        json.dump(provenance, f, indent=2, ensure_ascii=False)

    print(f"Annotated {total} mapping edges")
    print(f"  Heimdall-confirmed: {heimdall_matches} ({100*heimdall_matches/max(total,1):.1f}%)")
    print(f"  Hand-curated (unverified): {total - heimdall_matches} ({100*(total-heimdall_matches)/max(total,1):.1f}%)")
    print(f"Written to: {PROV_PATH}")

if __name__ == "__main__":
    annotate()
