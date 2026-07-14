#!/usr/bin/env python3
"""
Generate provenance for existing mappings.
"""
import sqlite3
import json
import os

def generate_provenance():
    """Generate provenance for existing mappings."""
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    # Get all existing mappings from mapping_provenance.json
    with open("data/mapping_provenance.json", encoding="utf-8") as f:
        provenance_data = json.load(f)
    
    # Clear existing authoritative mappings
    conn.execute("DELETE FROM authoritative_mapping")
    
    # Insert new authoritative mappings
    for entry in provenance_data:
        cwe_id = entry.get("cwe")
        framework = entry.get("framework")
        control = entry.get("control")
        
        if cwe_id and framework and control:
            # Find framework_id
            framework_result = conn.execute(
                "SELECT framework_id FROM framework WHERE name = ?",
                (framework,)
            ).fetchone()
            
            if framework_result:
                framework_id = framework_result["framework_id"]
                
                # Find control_id
                control_result = conn.execute(
                    "SELECT control_id FROM control WHERE framework_id = ? AND external_ref = ?",
                    (framework_id, control)
                ).fetchone()
                
                if control_result:
                    control_id = control_result["control_id"]
                    
                    conn.execute("""
                        INSERT INTO authoritative_mapping 
                        (cwe_id, framework_id, control_id, source_type, source_url, 
                         source_version, confidence, is_verified, provenance)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        cwe_id,
                        framework_id,
                        control_id,
                        entry.get("source", "hand-curated"),
                        entry.get("source_url", ""),
                        "4.20",
                        entry.get("confidence", None),
                        entry.get("source") != "hand-curated",
                        json.dumps(entry)
                    ))
    
    conn.commit()
    conn.close()
    print(f"Generated provenance for {len(provenance_data)} mappings")

def main():
    print("Generating provenance...")
    generate_provenance()
    print("Provenance generation completed successfully")

if __name__ == "__main__":
    main()
