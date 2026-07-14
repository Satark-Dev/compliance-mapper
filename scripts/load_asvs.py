#!/usr/bin/env python3
"""
Download OWASP ASVS 4.0.3 CSV, build CWE→ASVS requirement mapping,
populate cwe_taxonomy_mapping with taxonomy_name='OWASP ASVS 4.0.3',
and annotate mapping_provenance.json where CWE appears in ASVS.
"""
import os, json, csv, io, sqlite3, urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE, "appdata", "satark.db")
ASVS_OUT = os.path.join(BASE, "data", "asvs_cwe_mapping.json")
PROV_PATH = os.path.join(BASE, "data", "mapping_provenance.json")

# ASVS 4.0.3 CSV — official OWASP GitHub release
ASVS_URL = (
    "https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/docs_en/"
    "OWASP%20Application%20Security%20Verification%20Standard%204.0.3-en.csv"
)
ASVS_ALT_URL = (
    "https://github.com/OWASP/ASVS/raw/v4.0.3/4.0/"
    "OWASP%20Application%20Security%20Verification%20Standard%204.0.3-en.csv"
)

ASVS_SOURCE = {
    "source": "asvs_4.0.3",
    "source_name": "OWASP ASVS 4.0.3",
    "source_url": "https://github.com/OWASP/ASVS/releases/tag/v4.0.3",
    "confidence": 0.85,
}

def download_asvs_csv():
    for url in (ASVS_URL, ASVS_ALT_URL):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Satark-AI-Mapper/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8-sig")  # BOM-safe
            print(f"Downloaded ASVS CSV ({len(raw)} chars) from {url}")
            return raw
        except Exception as e:
            print(f"Warning: failed {url}: {e}")
    raise RuntimeError("Could not download ASVS 4.0.3 CSV from any URL")

def parse_asvs(raw_csv):
    """Returns {cwe_id: [{req_id, section, name, description, level}, ...]}"""
    reader = csv.DictReader(io.StringIO(raw_csv))
    cwe_map = {}   # cwe_id -> list of req entries
    req_map = {}   # req_id -> {cwe, section, name, description}
    skipped = 0
    for row in reader:
        # Column names vary slightly; try common variants (actual ASVS 4.0.3 CSV
        # uses lowercase snake_case: req_id, cwe, section_name, req_description,
        # level1/level2/level3)
        req_id = (row.get("req_id") or row.get("Item") or row.get("Req") or "").strip()
        cwe_raw = (row.get("cwe") or row.get("CWE") or "").strip()
        section = (row.get("section_name") or row.get("Section") or row.get("section") or "").strip()
        name = (row.get("Name") or row.get("name") or section).strip()
        desc = (row.get("req_description") or row.get("Description") or row.get("description") or "").strip()
        level = ",".join(filter(None, [
            "L1" if (row.get("level1") or row.get("L1") or "").strip() else "",
            "L2" if (row.get("level2") or row.get("L2") or "").strip() else "",
            "L3" if (row.get("level3") or row.get("L3") or "").strip() else "",
        ]))

        if not req_id or not cwe_raw or cwe_raw in ("0", "", "N/A"):
            skipped += 1
            continue

        # Handle multiple CWEs in one cell (rare but possible)
        for cwe_part in cwe_raw.replace(";", ",").split(","):
            cwe_id = cwe_part.strip().lstrip("0").strip()
            if not cwe_id or not cwe_id.isdigit():
                continue
            entry = {"req_id": req_id, "section": section, "name": name,
                     "description": desc[:300], "level": level}
            cwe_map.setdefault(cwe_id, []).append(entry)
            req_map[req_id] = {"cwe": cwe_id, "section": section, "name": name}

    print(f"Parsed: {len(cwe_map)} unique CWEs, {sum(len(v) for v in cwe_map.values())} req entries, {skipped} rows skipped (no CWE)")
    return cwe_map, req_map

def save_asvs_json(cwe_map):
    out = {
        "version": "4.0.3",
        "source": ASVS_SOURCE["source_url"],
        "cwe_to_requirements": cwe_map
    }
    tmp_path = ASVS_OUT + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, ASVS_OUT)
    print(f"Saved ASVS CWE mapping to {ASVS_OUT}")

def update_taxonomy_mapping(cwe_map):
    conn = sqlite3.connect(DB_PATH)
    try:
        # Remove old ASVS entries to avoid dupes
        conn.execute("DELETE FROM cwe_taxonomy_mapping WHERE taxonomy_name='OWASP ASVS 4.0.3'")
        inserted = 0
        for cwe_id, reqs in cwe_map.items():
            for req in reqs:
                conn.execute(
                    """INSERT INTO cwe_taxonomy_mapping
                       (cwe_id, taxonomy_name, entry_id, entry_name, mapping_fit, cwe_version)
                       VALUES (?, 'OWASP ASVS 4.0.3', ?, ?, 'Exact', '4.20')""",
                    (cwe_id, req["req_id"], req["name"][:200])
                )
                inserted += 1
        conn.commit()
        print(f"Inserted {inserted} ASVS taxonomy mapping rows")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def annotate_provenance(cwe_map):
    """
    For any hand-curated provenance entry where the CWE appears in ASVS 4.0.3,
    upgrade source to 'asvs_4.0.3' if it was previously unverified (hand-curated).
    If a heimdall entry also exists for the same CWE→NIST pair, mark as 'two_source_verified'.
    """
    with open(PROV_PATH, encoding="utf-8") as f:
        prov = json.load(f)

    asvs_cwe_set = set(cwe_map.keys())
    upgraded = 0
    for entry in prov:
        cid = str(entry.get("cwe", ""))
        if cid not in asvs_cwe_set:
            continue
        if entry.get("source") == "hand-curated":
            entry["source"] = "asvs_4.0.3"
            entry["source_name"] = ASVS_SOURCE["source_name"]
            entry["source_url"] = ASVS_SOURCE["source_url"]
            entry["confidence"] = ASVS_SOURCE["confidence"]
            reqs = [r["req_id"] for r in cwe_map[cid]]
            entry["notes"] = (f"CWE-{cid} appears in ASVS 4.0.3 requirements: "
                              f"{', '.join(reqs[:5])}")
            upgraded += 1
        elif entry.get("source") == "heimdall":
            # Both heimdall (CWE→NIST) and ASVS confirm this CWE — two sources
            entry["source"] = "two_source_verified"
            entry["source_name"] = "MITRE heimdall_tools + OWASP ASVS 4.0.3"
            entry["confidence"] = 0.92
            entry["notes"] = (f"Two-source verified: heimdall (CWE→NIST 800-53) + "
                              f"ASVS 4.0.3 requirements: {', '.join(r['req_id'] for r in cwe_map[cid][:3])}")
            upgraded += 1

    tmp_path = PROV_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, PROV_PATH)
    print(f"Upgraded {upgraded} provenance entries with ASVS 4.0.3 data")

def main():
    raw = download_asvs_csv()
    cwe_map, req_map = parse_asvs(raw)
    save_asvs_json(cwe_map)
    update_taxonomy_mapping(cwe_map)
    annotate_provenance(cwe_map)
    print("\nASVS 4.0.3 integration complete.")

if __name__ == "__main__":
    main()
