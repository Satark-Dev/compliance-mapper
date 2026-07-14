#!/usr/bin/env python3
"""
Load CWE taxonomy mappings from MITRE CWE data.
"""
import json
import sqlite3
import os

def load_cwe_taxonomy_mappings():
    """Load CWE taxonomy mappings from MITRE CWE data."""
    # Load CWE hierarchy data
    hierarchy_path = os.path.join(os.path.dirname(__file__), "..", "data", "cwe_hierarchy.json")
    
    with open(hierarchy_path, encoding="utf-8") as f:
        hierarchy_data = json.load(f)
    
    cwes = hierarchy_data.get("cwes", {})
    
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    # Clear existing CWE taxonomy mappings
    conn.execute("DELETE FROM cwe_taxonomy_mapping")
    
    # Insert CWE taxonomy mappings
    for cwe_id, cwe_info in cwes.items():
        # Add CWE itself as a taxonomy mapping
        conn.execute("""
            INSERT OR REPLACE INTO cwe_taxonomy_mapping 
            (cwe_id, taxonomy_name, entry_id, entry_name, mapping_fit, cwe_version)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            cwe_id,
            "CWE Hierarchy",
            cwe_id,
            cwe_info.get("name", ""),
            "Direct",
            "4.20"
        ))
        
        # Add parent-child relationships as taxonomy mappings
        children = cwe_info.get("children", [])
        for child_id in children:
            conn.execute("""
                INSERT OR REPLACE INTO cwe_taxonomy_mapping 
                (cwe_id, taxonomy_name, entry_id, entry_name, mapping_fit, cwe_version)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                cwe_id,
                "CWE Hierarchy",
                child_id,
                cwe_info.get("name", ""),
                "Parent",
                "4.20"
            ))
    
    conn.commit()
    conn.close()
    print(f"Loaded {len(cwes)} CWE taxonomy mappings")

def main():
    print("Loading CWE taxonomy mappings...")
    load_cwe_taxonomy_mappings()
    print("CWE taxonomy mappings loading completed successfully")

if __name__ == "__main__":
    main()
