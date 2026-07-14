#!/usr/bin/env python3
"""
fix_framework_controls.py

Fixes two issues in the Satark AI database:
1. Populates the empty `control` table from the catalog in data/mapping_data.json
2. Updates the `framework` table with correct revision and authority metadata
"""

import json
import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "appdata", "satark.db")
MAPPING_DATA_PATH = os.path.join(BASE_DIR, "data", "mapping_data.json")

FRAMEWORK_META = {
    "ISO 27001:2022":                      ("2022",              "ISO/IEC"),
    "SOC 2 - Security (Common Criteria)":  ("2017",              "AICPA"),
    "SOC 2 - Availability":                ("2017",              "AICPA"),
    "SOC 2 - Confidentiality":             ("2017",              "AICPA"),
    "SOC 2 - Processing Integrity":        ("2017",              "AICPA"),
    "SOC 2 - Privacy":                     ("2017",              "AICPA"),
    "GDPR (EU)":                           ("2016/679",          "EU (EUR-Lex)"),
    "GDPR (UK)":                           ("DPA 2018",          "ICO/UK Gov"),
    "PCI DSS v4.0.1":                      ("4.0.1",             "PCI SSC"),
    "PCI DSS v4.0":                        ("4.0",               "PCI SSC"),
    "PCI DSS SAQ D v4.0":                  ("4.0",               "PCI SSC"),
    "Cyber Essentials":                    ("v3.2",              "NCSC/IASME"),
    "Cyber Essentials Plus":               ("v3.2",              "NCSC/IASME"),
    "HIPAA Security Rule":                 ("45 CFR 164 Sub.C",  "HHS"),
    "FedRAMP Low (NIST 800-53 r5)":        ("r5",                "NIST/FedRAMP PMO"),
    "NIST CSF v2.0":                       ("2.0",               "NIST"),
    "DPDP Act 2023 (India)":               ("Act No. 22/2023",   "MeitY"),
}


def main():
    print(f"Loading mapping data from: {MAPPING_DATA_PATH}")
    with open(MAPPING_DATA_PATH, "r", encoding="utf-8") as f:
        mapping_data = json.load(f)

    catalog = mapping_data.get("catalog", {})
    print(f"Frameworks in catalog: {len(catalog)}")

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()

        # Step 1: Update framework table with correct revision and authority
        print("\nUpdating framework metadata...")
        update_count = 0
        for name, (revision, authority) in FRAMEWORK_META.items():
            result = cur.execute(
                "UPDATE framework SET revision=?, authority=? WHERE name=?",
                (revision, authority, name)
            )
            if result.rowcount > 0:
                print(f"  Updated: {name} -> revision={revision}, authority={authority}")
                update_count += result.rowcount
            else:
                print(f"  WARNING: Framework not found in DB: {name}")

        print(f"Updated {update_count} framework rows.")

        # Step 2: Build a name->framework_id lookup from the DB
        framework_rows = cur.execute(
            "SELECT framework_id, name FROM framework"
        ).fetchall()
        framework_id_map = {r["name"]: r["framework_id"] for r in framework_rows}

        # Step 3: Clear existing control rows (idempotent re-run)
        existing = conn.execute("SELECT COUNT(*) AS cnt FROM control").fetchone()["cnt"]
        if existing > 0:
            print(f"\nClearing {existing} existing control rows for clean re-insert...")
            cur.execute("DELETE FROM control")

        # Step 4: Insert controls from catalog
        print("\nInserting controls...")
        total_inserted = 0
        skipped_frameworks = []

        for framework_name, controls in catalog.items():
            if not isinstance(controls, dict):
                print(f"WARNING: skipping {framework_name} — catalog entry is not a dict: {type(controls)}")
                continue

            framework_id = framework_id_map.get(framework_name)
            if framework_id is None:
                print(f"  WARNING: No framework_id found for '{framework_name}', skipping.")
                skipped_frameworks.append(framework_name)
                continue

            meta = FRAMEWORK_META.get(framework_name)
            if meta is None:
                print(f"WARNING: no metadata for framework '{framework_name}', using defaults")
                meta = ("unknown", "unknown")
            revision, authority = meta

            rows_to_insert = []
            for control_id, title in controls.items():
                rows_to_insert.append((
                    framework_id,
                    control_id,
                    title,
                    "",         # text field is empty
                    revision,
                ))

            cur.executemany(
                "INSERT INTO control (framework_id, external_ref, title, text, framework_revision) "
                "VALUES (?, ?, ?, ?, ?)",
                rows_to_insert
            )
            print(f"  {framework_name}: inserted {len(rows_to_insert)} controls")
            total_inserted += len(rows_to_insert)

        conn.commit()
    finally:
        conn.close()

    print(f"\nDone. Total controls inserted: {total_inserted}")
    if skipped_frameworks:
        print(f"Skipped frameworks (not in DB): {skipped_frameworks}")


if __name__ == "__main__":
    main()
