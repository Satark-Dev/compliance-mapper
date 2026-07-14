#!/usr/bin/env python3
"""
Validate engine mappings against authoritative sources.
"""
import sqlite3
import json

def validate_mappings():
    """Validate engine mappings against authoritative sources."""
    conn = sqlite3.connect("appdata/satark.db")
    conn.row_factory = sqlite3.Row
    
    # Get all mappings from the authoritative_mapping table
    mappings = conn.execute("SELECT * FROM authoritative_mapping").fetchall()
    
    print(f"Validating {len(mappings)} authoritative mappings")
    
    # Load existing engine mappings from mapping_data.json
    with open("data/mapping_data.json", encoding="utf-8") as f:
        engine_data = json.load(f)
    
    engine_mappings = {}
    for cwe_id, cwe_info in engine_data.get("cwes", {}).items():
        for framework, controls in cwe_info.get("mapping", {}).items():
            for control in controls:
                control_id = control[0]
                engine_mappings[(cwe_id, framework, control_id)] = control
    
    # Compare authoritative mappings with engine mappings
    validation_results = []
    for mapping in mappings:
        cwe_id = mapping["cwe_id"]
        framework_id = mapping["framework_id"]
        control_id = mapping["control_id"]
        
        engine_key = (cwe_id, framework_id, control_id)
        if engine_key in engine_mappings:
            validation_results.append({
                "status": "MATCH",
                "cwe_id": cwe_id,
                "framework_id": framework_id,
                "control_id": control_id,
                "engine_control": engine_mappings[engine_key]
            })
        else:
            validation_results.append({
                "status": "MISMATCH",
                "cwe_id": cwe_id,
                "framework_id": framework_id,
                "control_id": control_id,
                "engine_control": None
            })
    
    # Save validation results
    with open("validation_results.json", "w", encoding="utf-8") as f:
        json.dump(validation_results, f, indent=2)
    
    conn.close()
    print(f"Validation completed: {len(validation_results)} mappings validated")
    print(f"Matches: {sum(1 for r in validation_results if r['status'] == 'MATCH')}")
    print(f"Mismatches: {sum(1 for r in validation_results if r['status'] == 'MISMATCH')}")

def main():
    print("Validating mappings...")
    validate_mappings()
    print("Validation completed successfully")

if __name__ == "__main__":
    main()
