#!/usr/bin/env python3
"""
Load CWE hierarchy data from MITRE CWE data.
"""
import json
import sqlite3
import os

def load_cwe_hierarchy():
    """Load CWE hierarchy data from MITRE CWE data."""
    # Load CWE hierarchy data
    hierarchy_path = os.path.join(os.path.dirname(__file__), "..", "data", "cwe_hierarchy.json")
    
    with open(hierarchy_path, encoding="utf-8") as f:
        hierarchy_data = json.load(f)
    
    cwes = hierarchy_data.get("cwes", {})
    
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    # Clear existing CWE hierarchy data
    conn.execute("DELETE FROM cwe_weakness")
    
    # Insert CWE hierarchy data
    for cwe_id, cwe_info in cwes.items():
        conn.execute("""
            INSERT INTO cwe_weakness 
            (cwe_id, name, abstraction, structure, status, mapping_usage, cwe_version)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            cwe_id,
            cwe_info.get("name", ""),
            cwe_info.get("abstraction", ""),
            cwe_info.get("structure", ""),
            cwe_info.get("status", ""),
            cwe_info.get("mapping_usage", ""),
            "4.20"
        ))
    
    conn.commit()
    conn.close()
    print(f"Loaded {len(cwes)} CWE hierarchy entries")

def main():
    print("Loading CWE hierarchy...")
    load_cwe_hierarchy()
    print("CWE hierarchy loading completed successfully")

if __name__ == "__main__":
    main()
