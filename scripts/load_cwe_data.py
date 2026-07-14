#!/usr/bin/env python3
"""
Load CWE data from MITRE sources into the database.
"""
import json
import sqlite3
import os
import requests
from pathlib import Path

def load_cwe_hierarchy():
    """Load CWE hierarchy data from cwe_hierarchy.json."""
    hierarchy_path = os.path.join(os.path.dirname(__file__), "..", "data", "cwe_hierarchy.json")
    
    with open(hierarchy_path, encoding="utf-8") as f:
        hierarchy_data = json.load(f)
    
    cwes = hierarchy_data.get("cwes", {})
    
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    for cwe_id, cwe_info in cwes.items():
        conn.execute("""
            INSERT OR REPLACE INTO cwe_weakness 
            (cwe_id, name, abstraction, structure, status, mapping_usage, cwe_version)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            cwe_id,
            cwe_info.get("name", ""),
            cwe_info.get("abstraction", ""),
            cwe_info.get("structure", ""),
            cwe_info.get("status", ""),
            cwe_info.get("mapping_usage", ""),
            cwe_info.get("cwe_version", "4.20")
        ))
    
    conn.commit()
    conn.close()
    print(f"Loaded {len(cwes)} CWE entries from hierarchy")

def load_cwe_taxonomy_mappings():
    """Load CWE taxonomy mappings from MITRE CWE data."""
    # For now, we'll use the existing mapping_provenance.json which contains CWE→framework mappings
    # This is a placeholder for future CWE taxonomy mapping loading
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    # Load existing CWE→framework mappings as taxonomy mappings for now
    with open("data/mapping_provenance.json", encoding="utf-8") as f:
        provenance_data = json.load(f)
    
    for entry in provenance_data:
        cwe_id = entry.get("cwe")
        framework = entry.get("framework")
        control = entry.get("control")
        
        if cwe_id and framework and control:
            conn.execute("""
                INSERT OR REPLACE INTO cwe_taxonomy_mapping
                (cwe_id, taxonomy_name, entry_id, entry_name, mapping_fit, cwe_version)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                cwe_id,
                framework,
                control,
                f"{framework}-{control}",
                entry.get("source", "hand-curated"),
                "4.20"
            ))
    
    conn.commit()
    conn.close()
    print(f"Loaded {len(provenance_data)} CWE taxonomy mappings")

def load_frameworks():
    """Load framework data from existing mapping_data.json."""
    mapping_path = os.path.join(os.path.dirname(__file__), "..", "data", "mapping_data.json")
    
    with open(mapping_path, encoding="utf-8") as f:
        mapping_data = json.load(f)
    
    frameworks = mapping_data.get("meta", {}).get("frameworks", {})
    catalog = mapping_data.get("catalog", {})
    
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    for framework_name in frameworks:
        framework_info = catalog.get(framework_name, {})
        controls = framework_info.get("controls", [])
        
        # Insert framework
        conn.execute("""
            INSERT OR REPLACE INTO framework 
            (name, revision, authority, source_url)
            VALUES (?, ?, ?, ?)
        """, (
            framework_name,
            "4.0",
            "Satark AI",
            "https://satark.ai"
        ))
        
        # Insert controls
        for control in controls:
            conn.execute("""
                INSERT OR REPLACE INTO control 
                (framework_id, external_ref, title, text, framework_revision)
                VALUES ((SELECT framework_id FROM framework WHERE name = ?), ?, ?, ?, ?)
            """, (
                framework_name,
                control.get("id", ""),
                control.get("title", ""),
                control.get("text", ""),
                "4.0"
            ))
    
    conn.commit()
    conn.close()
    print(f"Loaded {len(frameworks)} frameworks")

def main():
    print("Loading CWE data...")
    load_cwe_hierarchy()
    load_cwe_taxonomy_mappings()
    load_frameworks()
    print("CWE data loading completed successfully")

if __name__ == "__main__":
    main()
