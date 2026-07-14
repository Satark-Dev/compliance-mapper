#!/usr/bin/env python3
"""
Download official NIST CPRT crosswalks:
  1. CSF 2.0 <-> SP 800-53 r5 (replaces the v1.1 xlsx)
  2. HIPAA (SP 800-66r2) <-> SP 800-53 r5 (for HIPAA chain verification)

Saves results to data/mapping_sources/.

IMPORTANT - probing notes (2026-06-15):
  The CPRT "OLIR" JSON API endpoints guessed in the original task spec
  (csrc.nist.gov/extensions/nudp/services/json/csf/download?olirEntryList=...)
  return HTTP 200 but IGNORE the `olirEntryList` query parameter entirely.
  Both "csf2-to-sp80053r5" and "nist-sp-800-66r2" values return the SAME
  generic CSF 2.0 Core export (an .xlsx with sheets ["Introduction","CSF 2.0"]
  containing only Function/Category/Subcategory/Implementation Examples /
  Informative References for the CSF 2.0 core -- NO SP 800-53 or HIPAA
  reference IDs at all). This is not usable as a crosswalk.

  No working CPRT REST/JSON API for OLIR crosswalk downloads could be found
  after probing several candidate paths under /extensions/nudp/api/cprt/*,
  /extensions/nudp/services/json/cprt/*, /extensions/nudp/services/json/olir/*,
  and the nudppublic Angular app bundles (no API base URL referenced in the
  shipped JS). The CPRT front-end likely calls a private/internal API not
  exposed at a guessable static path.

  This script therefore:
    1. Saves the generic CSF 2.0 Core xlsx for reference/inspection (it DOES
       contain the official CSF 2.0 function/category/subcategory IDs such as
       GV.OC-01, which Task 5/7 may still find useful for ID validation, even
       though it has no 800-53 crosswalk column).
    2. Attempts the documented xlsx fallback locations for the official
       "SP 800-53 r5 to CSF 2.0" mapping spreadsheet.
    3. If neither yields a real crosswalk, leaves a clear marker so Task 5/7
       know to use the existing CSF 1.1 crosswalk (csf-to-800-53-mappings.xlsx)
       with an ID-translation step, or hand-curated CSF 2.0 mappings, instead.
"""
import os
import urllib.request
import urllib.error

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(BASE, "data", "mapping_sources")

# These return HTTP 200 but, as of 2026-06-15, the olirEntryList parameter is
# ignored and both return the same generic CSF 2.0 Core export (no crosswalk
# data). Saved anyway for reference / future re-check, clearly labeled.
CPRT_CORE_EXPORT_URL = "https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirEntryList=csf2-to-sp80053r5"
CPRT_CORE_EXPORT_OUT = "csf2-core-export-RAW.xlsx"

# Candidate official "SP 800-53 r5 <-> CSF 2.0" mapping spreadsheet locations.
# These are best-guess URLs based on NIST's historical naming conventions for
# the SP 800-53 r5 / CSF crosswalk supplemental materials.
CSF2_XLSX_CANDIDATES = [
    "https://csrc.nist.gov/csrc/media/Publications/sp/800-53/r5/final/documents/sp800-53r5-to-csf2-v1-1-mapping.xlsx",
    "https://csrc.nist.gov/files/CPRT/sp800-53r5/sp800-53r5-to-csf-2.0-mappings.xlsx",
    "https://csrc.nist.gov/CSRC/media/Projects/cprt/documents/mappings/sp800-53r5-to-csf-2.0.xlsx",
]
CSF2_XLSX_OUT = "csf2-to-sp80053r5-olir.xlsx"

# Candidate official "HIPAA SP 800-66r2 <-> SP 800-53 r5" crosswalk locations.
HIPAA_XLSX_CANDIDATES = [
    "https://csrc.nist.gov/csrc/media/Publications/sp/800-66/rev-2/final/documents/sp800-66r2-mapping-table.xlsx",
    "https://csrc.nist.gov/files/CPRT/sp800-66r2/sp800-66r2-to-sp800-53r5-mappings.xlsx",
    "https://csrc.nist.gov/CSRC/media/Projects/cprt/documents/mappings/sp800-66r2-to-sp800-53r5.xlsx",
]
HIPAA_XLSX_OUT = "hipaa-sp80066r2-olir.xlsx"

HEADERS = {"User-Agent": "Satark-AI-Mapper/1.0"}


def is_xlsx(raw: bytes) -> bool:
    """xlsx files are zip archives -> start with 'PK'."""
    return raw[:2] == b"PK"


def download_to_temp(url, timeout=60):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def save_raw(raw: bytes, out_path: str):
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(raw)
    os.replace(tmp_path, out_path)


def try_candidates(candidates, out_path, description):
    """Try each candidate URL; save the first one that downloads successfully
    as a non-trivial xlsx (zip) file. Returns True on success."""
    for url in candidates:
        print(f"  Trying {url} ...")
        try:
            raw = download_to_temp(url)
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, TimeoutError) as e:
            print(f"    failed: {e}")
            continue

        if len(raw) < 1024:
            print(f"    response too small ({len(raw)} bytes), skipping")
            continue

        if is_xlsx(raw):
            save_raw(raw, out_path)
            print(f"  Saved {description} (xlsx, {len(raw)//1024} KB) -> {out_path}")
            return True
        else:
            print(f"    unexpected content type (not xlsx), skipping")

    print(f"  No working source found for {description}.")
    return False


def fetch_generic_csf2_core_export():
    """Download the generic CSF 2.0 Core export for reference. Known to NOT
    contain an SP 800-53 crosswalk as of 2026-06-15, but saved for inspection
    since it does contain official CSF 2.0 subcategory IDs (GV.OC-01 etc)."""
    out_path = os.path.join(OUT_DIR, CPRT_CORE_EXPORT_OUT)
    print("Downloading generic CSF 2.0 Core export (reference only, no 800-53 crosswalk)...")
    try:
        raw = download_to_temp(CPRT_CORE_EXPORT_URL)
        if is_xlsx(raw):
            save_raw(raw, out_path)
            print(f"  Saved ({len(raw)//1024} KB) -> {out_path}")
            return True
        else:
            print("  Response was not an xlsx; not saving.")
            return False
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, TimeoutError) as e:
        print(f"  WARNING: {e}")
        return False


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    fetch_generic_csf2_core_export()

    print("\nAttempting CSF 2.0 <-> SP 800-53 r5 crosswalk download...")
    csf2_ok = try_candidates(
        CSF2_XLSX_CANDIDATES,
        os.path.join(OUT_DIR, CSF2_XLSX_OUT),
        "CSF 2.0 <-> SP 800-53 r5 crosswalk",
    )

    print("\nAttempting HIPAA (SP 800-66r2) <-> SP 800-53 r5 crosswalk download...")
    hipaa_ok = try_candidates(
        HIPAA_XLSX_CANDIDATES,
        os.path.join(OUT_DIR, HIPAA_XLSX_OUT),
        "HIPAA SP 800-66r2 <-> SP 800-53 r5 crosswalk",
    )

    print("\n--- Summary ---")
    print(f"CSF 2.0 <-> SP 800-53 r5 crosswalk:  {'OK' if csf2_ok else 'NOT FOUND'}")
    print(f"HIPAA SP 800-66r2 <-> SP 800-53 r5:  {'OK' if hipaa_ok else 'NOT FOUND'}")

    if not csf2_ok:
        print(
            "\nNOTE: No official CSF 2.0 <-> SP 800-53 r5 crosswalk could be "
            "downloaded automatically. The existing 'csf-to-800-53-mappings.xlsx' "
            "(CSF v1.1) remains in data/mapping_sources/. Task 5/7 should either:\n"
            "  - manually download the NIST CPRT 'SP 800-53 r5 to CSF 2.0' export "
            "(https://csrc.nist.gov/Projects/cprt/catalog#/cprt/framework/version/CSF/2.0) "
            "and place it in data/mapping_sources/, or\n"
            "  - use a CSF 1.1 -> CSF 2.0 subcategory ID translation table together "
            "with the existing v1.1 crosswalk, or\n"
            "  - rely on hand-curated CSF 2.0 mappings with appropriate confidence "
            "scores."
        )
    if not hipaa_ok:
        print(
            "\nNOTE: No HIPAA SP 800-66r2 <-> SP 800-53 r5 crosswalk could be "
            "downloaded automatically. Task 5 should use the embedded "
            "HIPAA->800-53 mappings fallback described in the plan."
        )

    print("\nNIST CPRT download attempt complete.")


if __name__ == "__main__":
    main()
