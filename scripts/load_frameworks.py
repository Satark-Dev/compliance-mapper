#!/usr/bin/env python3
"""
Load framework data from existing mapping_data.json.
"""
import json
import sqlite3
import os

def load_frameworks():
    """Load framework data from existing mapping_data.json."""
    mapping_path = os.path.join(os.path.dirname(__file__), "..", "data", "mapping_data.json")
    
    with open(mapping_path, encoding="utf-8") as f:
        mapping_data = json.load(f)
    
    frameworks = mapping_data.get("meta", {}).get("frameworks", {})
    catalog = mapping_data.get("catalog", {})
    
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    # Clear existing framework data
    conn.execute("DELETE FROM control")
    conn.execute("DELETE FROM framework")
    
    # Insert frameworks
    for framework_name in frameworks:
        framework_info = catalog.get(framework_name, {})
        controls = framework_info.get("controls", [])
        
        # Insert framework
        conn.execute("""
            INSERT INTO framework 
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
                INSERT INTO control 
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
    print("Loading frameworks...")
    load_frameworks()
    print("Frameworks loading completed successfully")

if __name__ == "__main__":
    main()
