#!/usr/bin/env python3
"""
Download SCF 2026.1 Excel, parse control-to-control crosswalk entries for
GDPR (EU), Cyber Essentials, DPDP Act, and PCI DSS v4.0, then annotate
mapping_provenance.json with 'scf_unofficial' source for currently
hand-curated edges in these frameworks.

SCF download: https://securecontrolsframework.com/free-content/scf-download
The free tier includes the full crosswalk Excel via a registration-gated
form. As an alternative, SCF publishes the full workbook on GitHub with no
registration required:
  https://github.com/securecontrolsframework/securecontrolsframework

If the automated download fails, accept the license on the SCF site and
download manually, or grab the .xlsx from the GitHub repo above. Save to:
  data/mapping_sources/SCF-2026.1.xlsx
"""
import os, json, re
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(BASE, "data", "mapping_sources")
SCF_PATH = os.path.join(SRC_DIR, "SCF-2026.1.xlsx")
SCF_OUT = os.path.join(SRC_DIR, "scf_crosswalk.json")
PROV_PATH = os.path.join(BASE, "data", "mapping_provenance.json")

SCF_URLS = [
    "https://securecontrolsframework.com/wp-content/uploads/SCF-2026.1.xlsx",
    "https://securecontrolsframework.com/wp-content/uploads/SCF.xlsx",
    "https://github.com/securecontrolsframework/securecontrolsframework/raw/main/Secure%20Controls%20Framework%20(SCF)%20-%202026.1.1.xlsx",
]

# The sheet containing the actual control-to-control crosswalk.
SCF_CROSSWALK_SHEET = "SCF 2026.1"

# Map our Satark framework names to (column header substrings to match).
# Matching is done against headers with newlines collapsed to spaces.
SCF_FRAMEWORK_TARGETS = {
    "GDPR (EU)":             ["EMEA EU GDPR"],
    "GDPR (UK)":             ["EMEA UK GDPR", "UK GDPR"],
    "Cyber Essentials":      ["EMEA UK Cyber Essentials"],
    "Cyber Essentials Plus": ["EMEA UK Cyber Essentials"],
    "DPDP Act 2023 (India)": ["APAC India DPDPA"],
    "PCI DSS v4.0.1":        ["PCI DSS 4.0.1"],
    "PCI DSS v4.0":          ["PCI DSS 4.0.1"],
    "PCI DSS SAQ D v4.0":    ["PCI DSS 4.0.1 SAQ D Merchant", "PCI DSS 4.0.1 SAQ D Service Provider"],
}

SCF_SOURCE = {
    "source": "scf_unofficial",
    "source_name": "Secure Controls Framework (SCF) 2026.1",
    "source_url": "https://securecontrolsframework.com",
    "confidence": 0.45,
    "notes": "SCF-derived mapping; SME-authored, not NIST-validated. Mark as unofficial."
}


def download_scf():
    if os.path.exists(SCF_PATH):
        print(f"SCF Excel already present: {SCF_PATH}")
        return True
    for url in SCF_URLS:
        try:
            print(f"Trying: {url}")
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (compatible; Satark-AI-Mapper/1.0)"
            })
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
            if len(raw) < 50_000:
                print(f"  Response too small ({len(raw)} bytes) -- likely a redirect page, not Excel")
                continue
            with open(SCF_PATH, "wb") as f:
                f.write(raw)
            print(f"  Downloaded {len(raw)//1024} KB -> {SCF_PATH}")
            return True
        except Exception as e:
            print(f"  Failed: {e}")
    print(f"""
SCF MANUAL DOWNLOAD REQUIRED:
  1. Visit: https://securecontrolsframework.com/free-content/scf-download
     (or grab the .xlsx directly from
      https://github.com/securecontrolsframework/securecontrolsframework )
  2. Fill in the form (if using the SCF site) and download the Excel file
  3. Save it as: {SCF_PATH}
  4. Re-run this script
""")
    return False


def _norm_header(h):
    return " ".join(str(h or "").split())


def parse_scf_excel():
    import openpyxl
    wb = openpyxl.load_workbook(SCF_PATH, read_only=True, data_only=True)

    try:
        if SCF_CROSSWALK_SHEET in wb.sheetnames:
            sheet = wb[SCF_CROSSWALK_SHEET]
        else:
            # Fall back: first non-hidden sheet
            sheet = None
            for sn in wb.sheetnames:
                ws = wb[sn]
                if ws.sheet_state != "hidden":
                    sheet = ws
                    break
            if not sheet:
                sheet = wb.active
            print(f"  WARNING: sheet '{SCF_CROSSWALK_SHEET}' not found, using '{sheet.title}'")

        rows_iter = sheet.iter_rows(values_only=True)
        headers = []
        for row in rows_iter:
            headers = [_norm_header(c) for c in row]
            if any(headers):
                break

        target_cols = {}
        for satark_fw, scf_patterns in SCF_FRAMEWORK_TARGETS.items():
            cols = []
            for idx, h in enumerate(headers):
                for pat in scf_patterns:
                    if pat.lower() in h.lower():
                        cols.append(idx)
                        break
            if cols:
                target_cols[satark_fw] = cols
            else:
                print(f"  WARNING: No SCF column found for '{satark_fw}' (patterns: {scf_patterns})")

        print(f"Matched SCF columns: {list(target_cols.keys())}")

        # The SCF control identifier column is "SCF #" (e.g. "GOV-01.1"), not
        # the descriptive "SCF Control" column.
        scf_ctl_col = next((i for i, h in enumerate(headers) if h.strip().upper() == "SCF #"), None)
        if scf_ctl_col is None:
            scf_ctl_col = next((i for i, h in enumerate(headers) if "SCF" in h.upper() and "#" in h), None)
            if scf_ctl_col is None:
                print("  WARNING: Could not locate 'SCF #' column; defaulting to column 0")
                scf_ctl_col = 0

        crosswalk = {}
        for row in rows_iter:
            if scf_ctl_col >= len(row):
                continue
            scf_ctl = str(row[scf_ctl_col]).strip() if row[scf_ctl_col] else ""
            if not scf_ctl or scf_ctl == "None":
                continue
            for satark_fw, col_idxs in target_cols.items():
                for col_idx in col_idxs:
                    if col_idx >= len(row):
                        continue
                    cell_val = str(row[col_idx]).strip() if row[col_idx] else ""
                    if not cell_val or cell_val == "None":
                        continue
                    fw_ctls = [x.strip() for x in cell_val.replace("\n", ";").split(";") if x.strip()]
                    if fw_ctls:
                        crosswalk.setdefault(scf_ctl, {}).setdefault(satark_fw, []).extend(fw_ctls)

        return crosswalk
    finally:
        wb.close()


def save_crosswalk(crosswalk):
    with open(SCF_OUT, "w", encoding="utf-8") as f:
        json.dump(crosswalk, f, indent=2, ensure_ascii=False)
    print(f"Saved SCF crosswalk to {SCF_OUT}")
    total = sum(len(v) for fw_map in crosswalk.values() for v in fw_map.values())
    print(f"  {len(crosswalk)} SCF controls, {total} framework->control references")


def _normalize_control_id(framework, ctl):
    """Normalize a control identifier for cross-source matching.

    SCF and Satark's hand-curated provenance use slightly different
    conventions for the same frameworks (e.g. 'Article 25' vs 'Art.25',
    'CE2' vs '2', 's.8(6)' vs '8(6)'). This collapses both sides to a
    common form before comparing.
    """
    c = (ctl or "").strip().upper()

    if framework in ("GDPR (EU)", "GDPR (UK)"):
        # SCF uses "Article 25" / "Article 32.1(c)" (sub-clauses dot-separated,
        # with trailing letter sub-points in parens). Satark's hand-curated
        # provenance uses "Art.25" / "Art.32" (article-level only) or
        # "Art.5(1)(f)" (numeric sub-clauses in parens).
        c = c.replace("ARTICLE", "ART.").replace("ART ", "ART.")
        c = c.replace("ART.", "ART.").strip()
        c = c.replace(" ", "")
        if not c.startswith("ART."):
            return c
        rest = c[len("ART."):]
        # Split into leading numeric/dot run and trailing (...) groups, e.g.
        # "5(1)(F)" -> num="5", parens=["1","F"]; "32.1(C)" -> num="32.1", parens=["C"]
        m = re.match(r"^([\d.]+)((?:\(\w+\))*)$", rest)
        if not m:
            return c
        num_part, paren_part = m.group(1), m.group(2)
        paren_groups = re.findall(r"\((\w+)\)", paren_part)
        # Numeric sub-clauses in parens (e.g. "(1)") become dot-separated;
        # letter sub-points (e.g. "(F)") stay as parens.
        for g in paren_groups:
            if g.isdigit():
                num_part = f"{num_part}.{g}"
            else:
                num_part = f"{num_part}({g})"
        return f"ART.{num_part}"

    if framework in ("Cyber Essentials", "Cyber Essentials Plus"):
        # "CE2" / "CE+VULN" vs SCF's bare "2"
        c = c.replace("CE+", "").replace("CE", "")
        return c.strip()

    if framework == "DPDP Act 2023 (India)":
        # "s.8(6)" vs SCF's "8(6)"
        if c.startswith("S."):
            c = c[2:]
        elif c.startswith("S "):
            c = c[2:]
        return c.strip()

    # PCI DSS and others: assume direct match on the raw control number
    return c


def annotate_provenance(crosswalk):
    # Build, per Satark framework, the set of normalized control IDs that
    # SCF maps to from at least one SCF control.
    scf_covers = {}
    for scf_ctl, fw_map in crosswalk.items():
        for satark_fw, fw_ctls in fw_map.items():
            norm_set = scf_covers.setdefault(satark_fw, set())
            for fc in fw_ctls:
                norm_set.add(_normalize_control_id(satark_fw, fc))

    with open(PROV_PATH, encoding="utf-8") as f:
        prov = json.load(f)

    upgraded = 0
    for entry in prov:
        fw = entry.get("framework", "")
        if fw not in SCF_FRAMEWORK_TARGETS:
            continue
        if entry.get("source") != "hand-curated":
            continue
        ctl_norm = _normalize_control_id(fw, entry.get("control") or "")
        covered = scf_covers.get(fw, set())
        matched = ctl_norm in covered
        if not matched and fw in ("GDPR (EU)", "GDPR (UK)") and ctl_norm.startswith("ART."):
            # Article-level provenance entries (e.g. "ART.25") match if SCF
            # covers any sub-clause of that article (e.g. "ART.25.1").
            matched = any(c.startswith(ctl_norm + ".") or c.startswith(ctl_norm + "(") for c in covered)
        if matched:
            entry["source"] = SCF_SOURCE["source"]
            entry["source_name"] = SCF_SOURCE["source_name"]
            entry["source_url"] = SCF_SOURCE["source_url"]
            entry["confidence"] = SCF_SOURCE["confidence"]
            entry["notes"] = SCF_SOURCE["notes"]
            upgraded += 1

    tmp_path = PROV_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, PROV_PATH)
    print(f"Annotated {upgraded} entries with SCF (unofficial)")


def main():
    os.makedirs(SRC_DIR, exist_ok=True)
    if not download_scf():
        print("Skipping SCF annotation (file not available). Re-run after manual download.")
        return

    crosswalk = parse_scf_excel()
    save_crosswalk(crosswalk)
    annotate_provenance(crosswalk)
    print("\nSCF integration complete.")


if __name__ == "__main__":
    main()
