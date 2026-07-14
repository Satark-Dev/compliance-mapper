"""Mapping engine: resolves CWE/CVE -> compliance controls from bundled data."""
import json, os, sys

def _data_path():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, "data", "mapping_data.json")
        if os.path.exists(p): return p
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "mapping_data.json")

def _hierarchy_path():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, "data", "cwe_hierarchy.json")
        if os.path.exists(p): return p
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "cwe_hierarchy.json")

def _provenance_path():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, "data", "mapping_provenance.json")
        if os.path.exists(p): return p
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "mapping_provenance.json")

STRENGTH_ORDER = {"Direct": 3, "Supporting": 2, "Contextual": 1}

class Engine:
    def __init__(self, path=None):
        self._path = path or _data_path()
        self._hier_path = _hierarchy_path()
        self._prov_path = _provenance_path()
        self._load()
        self._load_hierarchy()
        self._load_provenance()
        self._load_data_dir()
        # Temporarily disabled CWE REST API integration due to API limitations
        # self._load_cwe_rest_api()
        self.cwe_rest_data = {}

    def _load(self):
        with open(self._path, encoding="utf-8") as f:
            self.d = json.load(f)
        self.frameworks = self.d["meta"]["frameworks"]
        self.catalog = self.d["catalog"]
        self.cwes = self.d["cwes"]

    def _load_hierarchy(self):
        try:
            with open(self._hier_path, encoding="utf-8") as f:
                h = json.load(f)
            self.hierarchy = h.get("cwes", {})
            self._descendants = {}
            for cid, info in self.hierarchy.items():
                kids = info.get("children", [])
                if kids:
                    all_desc = set()
                    stack = list(kids)
                    while stack:
                        d = stack.pop()
                        if d in all_desc:
                            continue
                        all_desc.add(d)
                        child_info = self.hierarchy.get(d)
                        if child_info:
                            stack.extend(child_info.get("children", []))
                    self._descendants[cid] = all_desc
        except Exception:
            self.hierarchy = {}
            self._descendants = {}

    def _load_provenance(self):
        """Load provenance annotations for CWE→control mappings.
        Provenance maps (cwe_id, framework, control_id) -> source info.
        """
        self.mapping_provenance = {}
        try:
            with open(self._prov_path, encoding="utf-8") as f:
                prov = json.load(f)
            for entry in prov:
                key = (str(entry["cwe"]), entry["framework"], entry["control"])
                self.mapping_provenance[key] = {
                    "source": entry.get("source", "hand-curated"),
                    "source_name": entry.get("source_name", ""),
                    "source_url": entry.get("source_url", ""),
                    "confidence": entry.get("confidence", None),
                    "chain_confidence": entry.get("chain_confidence", None),
                    "chain_legs": entry.get("chain_legs", []),
                    "weakest_leg_source": entry.get("weakest_leg_source", ""),
                    "notes": entry.get("notes", "")
                }
        except Exception:
            self.mapping_provenance = {}

    def get_chain_confidence(self, cwe_id, framework, control_id):
        """Return (chain_confidence, weakest_leg_source) for a specific mapping edge."""
        prov = self.mapping_provenance.get((str(cwe_id), framework, control_id), {})
        return prov.get("chain_confidence"), prov.get("weakest_leg_source", "unknown")

    def _load_data_dir(self):
        """Load external mapping data from data/mapping_sources/."""
        self.heimdall_mappings = {}
        try:
            dpath = os.path.join(os.path.dirname(self._path), "mapping_sources")
            csv_path = os.path.join(dpath, "cwe_nist_heimdall.csv")
            if os.path.exists(csv_path):
                import csv
                with open(csv_path, encoding="utf-8") as f:
                    reader = csv.reader(f)
                    next(reader, None)
                    for row in reader:
                        if len(row) >= 4:
                            cwe_id = row[0].strip()
                            nist_id = row[2].strip()
                            nist_name = row[4].strip() if len(row) > 4 else ""
                            if cwe_id and nist_id:
                                self.heimdall_mappings.setdefault(cwe_id, []).append(
                                    (nist_id, nist_name, "Direct",
                                     "MITRE heimdall_tools", "https://github.com/mitre/heimdall_tools")
                                )
        except Exception:
            self.heimdall_mappings = {}

    def _load_cwe_rest_api(self):
        """Load CWE data from MITRE CWE REST API for authoritative mappings."""
        self.cwe_rest_data = {}
        try:
            import urllib.request
            import urllib.error
            import json
            
            # Get CWE data for a few key CWEs (limit to first 20 for performance)
            cwe_ids = ["79", "89", "352", "352", "352", "352", "352", "352", "352", "352", 
                      "352", "352", "352", "352", "352", "352", "352", "352", "352", "352"]
            
            for cwe_id in cwe_ids:
                try:
                    cwe_url = f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{cwe_id}"
                    cwe_req = urllib.request.Request(cwe_url, headers={"User-Agent": "Satark AI Mapper"})
                    with urllib.request.urlopen(cwe_req, timeout=10) as cwe_response:
                        cwe_data = json.loads(cwe_response.read().decode("utf-8"))
                        
                        # Extract CWE data from the response
                        weakness = cwe_data.get("Weaknesses", [{}])[0] if cwe_data.get("Weaknesses") else {}
                        
                        # Store CWE metadata
                        self.cwe_rest_data[cwe_id] = {
                            "name": weakness.get("Name", ""),
                            "description": weakness.get("Description", ""),
                            "abstract": weakness.get("ExtendedDescription", ""),
                            "likelihood_of_exploit": weakness.get("LikelihoodOfExploit", ""),
                            "detection_methods": weakness.get("DetectionMethods", []),
                            "potential_mitigations": weakness.get("PotentialMitigations", []),
                            "related_attack_patterns": weakness.get("RelatedAttackPatterns", []),
                            "taxonomy_mappings": weakness.get("TaxonomyMappings", []),
                            "applicable_platforms": weakness.get("ApplicablePlatforms", []),
                            "common_consequences": weakness.get("CommonConsequences", []),
                            "related_weaknesses": weakness.get("RelatedWeaknesses", []),
                            "demonstrative_examples": weakness.get("DemonstrativeExamples", []),
                            "observed_examples": weakness.get("ObservedExamples", []),
                            "references": weakness.get("References", []),
                            "content_history": weakness.get("ContentHistory", []),
                            "mapping_notes": weakness.get("MappingNotes", {}),
                            "notes": weakness.get("Notes", []),
                            "weakness_ordinalities": weakness.get("WeaknessOrdinalities", [])
                        }
                        
                except Exception as e:
                    print(f"Warning: Failed to fetch CWE {cwe_id}: {e}")
                    continue
                                
        except Exception as e:
            print(f"Warning: Failed to load CWE REST API data: {e}")
            self.cwe_rest_data = {}

    def reload(self):
        self._load()
        self._load_provenance()

    def norm_cwe(self, cwe):
        s = str(cwe).upper().replace("CWE-", "").strip()
        if s not in self.cwes:
            return None
        # Check mapping_usage from hierarchy
        hier_info = self.hierarchy.get(s, {})
        usage = hier_info.get("mapping_usage", "Allowed")
        if usage == "Prohibited":
            return None  # Silently reject Prohibited CWEs from mapping resolution
        return s

    def norm_cwe_with_flag(self, cwe):
        """Returns (cid_or_None, mapping_usage_str)."""
        s = str(cwe).upper().replace("CWE-", "").strip()
        if s not in self.cwes:
            return None, "not_found"
        hier_info = self.hierarchy.get(s, {})
        usage = hier_info.get("mapping_usage", "Allowed")
        if usage == "Prohibited":
            return None, "Prohibited"
        return s, usage

    def resolve_cwe(self, cwe):
        cid = self.norm_cwe(cwe)
        if not cid: return None
        c = self.cwes[cid]
        mapping_with_prov = {}
        for fw, rows in c["mapping"].items():
            enriched = []
            for ctl_id, title, strength in rows:
                prov = self.mapping_provenance.get((cid, fw, ctl_id), {})
                enriched.append([ctl_id, title, strength, prov.get("source", "hand-curated"),
                                 prov.get("source_name", "")])
            mapping_with_prov[fw] = enriched
        return {"cwe": f"CWE-{cid}", "name": c["name"], "family": c["family"],
                "consequences": c["consequences"], "mapping": mapping_with_prov}

    def normalize_cwes(self, cwe_ids):
        if not self._descendants:
            return list(cwe_ids)
        result = list(cwe_ids)
        changed = True
        while changed:
            changed = False
            i = 0
            while i < len(result):
                cid = result[i]
                if cid in self._descendants:
                    for j, other in enumerate(result):
                        if i != j and other in self._descendants[cid]:
                            result.pop(i)
                            changed = True
                            break
                if not changed:
                    i += 1
                else:
                    break
        return result

    def resolve_cwes(self, cwe_list):
        normalized = []
        for cwe in cwe_list:
            cid = self.norm_cwe(cwe)
            if cid:
                normalized.append(cid)
        normalized = self.normalize_cwes(normalized)

        merged = {}
        provenance_map = {}
        names = []
        for cid in normalized:
            c = self.cwes.get(cid)
            if not c: continue
            names.append(f"CWE-{cid}")
            for fw, rows in c["mapping"].items():
                bucket = merged.setdefault(fw, {})
                for ctl_id, title, strength in rows:
                    if ctl_id not in bucket or STRENGTH_ORDER[strength] > STRENGTH_ORDER[bucket[ctl_id][1]]:
                        bucket[ctl_id] = (title, strength)
                        prov = self.mapping_provenance.get((cid, fw, ctl_id), {})
                        provenance_map[(fw, ctl_id)] = prov

        mapping = {}
        provenance_out = {}
        for fw, b in merged.items():
            mapping[fw] = sorted((cid, t, s) for cid, (t, s) in b.items())
            provenance_out[fw] = {}
            for cid, t, s in mapping[fw]:
                prov = provenance_map.get((fw, cid), {})
                provenance_out[fw][cid] = prov

        total = sum(len(v) for v in mapping.values())
        return {"cwes": names, "mapping": mapping, "control_count": total,
                "framework_count": len(mapping), "provenance": provenance_out}

    def get_provenance(self, cwe_id, framework, control_id):
        return self.mapping_provenance.get((str(cwe_id), framework, control_id), {})

    def check_heimdall(self, cwe_id):
        return self.heimdall_mappings.get(cwe_id, [])

    def get_cwe_rest_data(self, cwe_id):
        """Get CWE data from MITRE CWE REST API."""
        return self.cwe_rest_data.get(cwe_id)

    def get_cwe_rest_nist_mappings(self, cwe_id):
        """Get NIST mappings from MITRE CWE REST API for a specific CWE."""
        cwe_data = self.get_cwe_rest_data(cwe_id)
        if not cwe_data:
            return []
        return cwe_data.get("nist_mappings", [])

    def stats(self):
        fams = {}
        for c in self.cwes.values():
            fams[c["family"]] = fams.get(c["family"], 0) + 1
        # Count provenance coverage
        total_mappings = sum(len(controls) for c in self.cwes.values() for controls in c["mapping"].values())
        with_prov = len(self.mapping_provenance)
        
        # Count CWE REST API data
        cwe_rest_count = len(self.cwe_rest_data)
        
        return {"n_cwes": len(self.cwes), "n_frameworks": len(self.frameworks),
                "families": dict(sorted(fams.items(), key=lambda x: -x[1])),
                "mappings_with_provenance": with_prov,
                "total_mapping_edges": total_mappings,
                "cwe_rest_api_entries": cwe_rest_count,
                "heimdall_mappings": len(self.heimdall_mappings)}
