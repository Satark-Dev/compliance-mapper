#!/usr/bin/env python3
"""
Download CWE 4.20 XML from MITRE, parse mapping_usage + abstraction + status,
update cwe_weakness table and cwe_hierarchy.json.
"""
import os, sqlite3, json, zipfile, io
import xml.etree.ElementTree as ET
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE, "appdata", "satark.db")
HIER_PATH = os.path.join(BASE, "data", "cwe_hierarchy.json")

CWE_XML_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
NS = {"cwe": "http://cwe.mitre.org/cwe-7"}

def download_and_parse():
    print(f"Downloading CWE XML from {CWE_XML_URL} ...")
    req = urllib.request.Request(CWE_XML_URL, headers={"User-Agent": "Satark-AI-Mapper/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        raw = resp.read()
    print(f"Downloaded {len(raw)//1024} KB")

    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        xml_candidates = [n for n in zf.namelist() if n.endswith(".xml")]
        if not xml_candidates:
            raise RuntimeError(f"No .xml file found in downloaded zip; contents: {zf.namelist()}")
        xml_name = xml_candidates[0]
        xml_bytes = zf.read(xml_name)
    print(f"Unzipped: {xml_name}")

    root = ET.fromstring(xml_bytes)
    weaknesses = root.find("cwe:Weaknesses", NS)
    categories = root.find("cwe:Categories", NS)
    views = root.find("cwe:Views", NS)

    entries = {}  # cwe_id -> {name, abstraction, status, mapping_usage, structure}

    def extract(element, type_tag, default_abstraction):
        if element is None:
            return
        for child in element:
            cid = child.get("ID", "")
            name = child.get("Name", "")
            abstraction = child.get("Abstraction", default_abstraction)
            status = child.get("Status", "")
            structure = child.get("Structure", "")
            # mapping_usage is in MappingNotes/Usage or the Weakness/@Mapping attribute
            mapping_usage = child.get("Mapping", "")
            if not mapping_usage:
                mn = child.find("cwe:Mapping_Notes", NS)
                if mn is not None:
                    usage_el = mn.find("cwe:Usage", NS)
                    if usage_el is not None:
                        mapping_usage = usage_el.text or ""
            entries[cid] = {
                "name": name,
                "abstraction": abstraction,
                "status": status,
                "mapping_usage": mapping_usage,
                "structure": structure,
            }

    extract(weaknesses, "Weakness", "Base")
    extract(categories, "Category", "Category")
    extract(views, "View", "View")

    # Categories and Views are always Prohibited per research guidance
    for cid, info in entries.items():
        if info["abstraction"] in ("Category", "View") and not info["mapping_usage"]:
            info["mapping_usage"] = "Prohibited"

    return entries

def update_db(entries):
    conn = sqlite3.connect(DB_PATH)
    try:
        updated = 0
        for cid, info in entries.items():
            conn.execute(
                """INSERT INTO cwe_weakness (cwe_id, name, abstraction, structure, status, mapping_usage, cwe_version)
                   VALUES (?, ?, ?, ?, ?, ?, '4.20')
                   ON CONFLICT(cwe_id) DO UPDATE SET
                     name=excluded.name, abstraction=excluded.abstraction,
                     structure=excluded.structure, status=excluded.status,
                     mapping_usage=excluded.mapping_usage, cwe_version='4.20'""",
                (cid, info["name"], info["abstraction"], info["structure"],
                 info["status"], info["mapping_usage"])
            )
            updated += 1
        conn.commit()
        print(f"Updated {updated} cwe_weakness rows")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def update_hierarchy(entries):
    with open(HIER_PATH, encoding="utf-8") as f:
        hier = json.load(f)
    cwes = hier.get("cwes", {})
    patched = 0
    for cid, info in entries.items():
        if cid in cwes:
            cwes[cid]["mapping_usage"] = info["mapping_usage"]
            cwes[cid]["status"] = info["status"]
            cwes[cid]["name"] = info["name"]
            patched += 1
    hier["version"] = "4.20"
    tmp_path = HIER_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(hier, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, HIER_PATH)
    print(f"Patched {patched} nodes in cwe_hierarchy.json")

def print_summary(entries):
    usage_counts = {}
    for info in entries.values():
        u = info["mapping_usage"] or "unknown"
        usage_counts[u] = usage_counts.get(u, 0) + 1
    print("\nmapping_usage distribution:")
    for u, cnt in sorted(usage_counts.items(), key=lambda x: -x[1]):
        print(f"  {u or '(empty)'}: {cnt}")

def main():
    entries = download_and_parse()
    print(f"Parsed {len(entries)} CWE entries")
    print_summary(entries)
    update_hierarchy(entries)
    update_db(entries)
    print("\nDone.")

if __name__ == "__main__":
    main()
