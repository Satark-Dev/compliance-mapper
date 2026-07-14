"""SQLite persistence for resolved CVEs."""
import sqlite3, json, threading, os, datetime as dt

# ── Upsert SQL ────────────────────────────────────────────────────────────────
# kev is intentionally hardcoded to 0 on INSERT and left unchanged (kev=kev)
# on UPDATE. KEV status is managed atomically via update_kev_full(), which
# resets and re-applies the entire CISA KEV list in one transaction.
_UPSERT_SQL = """
    INSERT INTO cve(
        id, cwes, cvss, severity, published, last_modified,
        kev, epss, epss_percentile, mapped_count, framework_count,
        mapping, description, first_seen, vuln_status, cve_source,
        kev_date_added, kev_vendor, kev_product, kev_vuln_name,
        kev_due_date, kev_required_action, kev_ransomware, kev_notes
    ) VALUES(?,?,?,?,?,?,0,?,?,?,?,?,?,datetime('now'),?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(id) DO UPDATE SET
        cwes=CASE WHEN excluded.cwes NOT IN ('[]','null') AND excluded.cwes IS NOT NULL
                  THEN excluded.cwes ELSE cwes END,
        cvss=COALESCE(excluded.cvss, cvss),
        severity=COALESCE(excluded.severity, severity),
        last_modified=excluded.last_modified,
        epss=COALESCE(excluded.epss, epss),
        epss_percentile=COALESCE(excluded.epss_percentile, epss_percentile),
        mapped_count=CASE WHEN excluded.mapped_count > 0
                          THEN excluded.mapped_count ELSE mapped_count END,
        framework_count=CASE WHEN excluded.framework_count > 0
                             THEN excluded.framework_count ELSE framework_count END,
        mapping=CASE WHEN excluded.mapping NOT IN ('{}','null') AND excluded.mapping IS NOT NULL
                     THEN excluded.mapping ELSE mapping END,
        description=CASE WHEN excluded.description != '' AND excluded.description IS NOT NULL
                         THEN excluded.description ELSE description END,
        vuln_status=COALESCE(excluded.vuln_status, vuln_status),
        cve_source=COALESCE(cve_source, excluded.cve_source)
"""

def _rec_params(rec):
    """Extract ordered param tuple for _UPSERT_SQL from a rec dict."""
    cwes    = rec.get("cwes", [])
    mapping = rec.get("mapping", {})
    return (
        rec["id"],
        json.dumps(cwes)    if isinstance(cwes, list) else (cwes or "[]"),
        rec.get("cvss"),
        rec.get("severity"),
        rec.get("published"),
        rec.get("lastModified") or rec.get("last_modified"),
        # kev=0 hardcoded in INSERT (see _UPSERT_SQL)
        rec.get("epss"),
        rec.get("epss_percentile"),
        rec.get("mapped_count", 0),
        rec.get("framework_count", 0),
        json.dumps(mapping) if isinstance(mapping, dict) else (mapping or "{}"),
        rec.get("description", ""),
        # first_seen = datetime('now') in SQL
        rec.get("vuln_status"),
        rec.get("cve_source"),
        rec.get("kev_date_added"),
        rec.get("kev_vendor"),
        rec.get("kev_product"),
        rec.get("kev_vuln_name"),
        rec.get("kev_due_date"),
        rec.get("kev_required_action"),
        rec.get("kev_ransomware"),
        rec.get("kev_notes"),
    )


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        self._init()

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        return c

    def _init(self):
        with self._conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("""CREATE TABLE IF NOT EXISTS cve(
                id TEXT PRIMARY KEY, cwes TEXT, cvss REAL, severity TEXT,
                published TEXT, last_modified TEXT, kev INTEGER DEFAULT 0,
                epss REAL, mapped_count INTEGER, framework_count INTEGER,
                mapping TEXT, description TEXT, first_seen TEXT)""")
            c.execute("""CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT)""")
        # Incremental schema migrations — safe to re-run
        for col, defn in [
            ("backlog_checked",     "TEXT"),
            ("epss_percentile",     "REAL"),
            ("vuln_status",         "TEXT"),
            ("cve_source",          "TEXT"),
            ("kev_date_added",      "TEXT"),
            ("kev_vendor",          "TEXT"),
            ("kev_product",         "TEXT"),
            ("kev_vuln_name",       "TEXT"),
            ("kev_due_date",        "TEXT"),
            ("kev_required_action", "TEXT"),
            ("kev_ransomware",      "TEXT"),
            ("kev_notes",           "TEXT"),
        ]:
            try:
                with self._conn() as c:
                    c.execute(f"ALTER TABLE cve ADD COLUMN {col} {defn}")
            except sqlite3.OperationalError:
                pass  # column already exists

    # ── Write ────────────────────────────────────────────────────────────────

    def upsert_cve(self, rec):
        with self.lock, self._conn() as c:
            c.execute(_UPSERT_SQL, _rec_params(rec))

    def upsert_cve_batch(self, records):
        """Bulk upsert — all records in a single transaction for speed."""
        if not records:
            return
        params = [_rec_params(r) for r in records]
        with self.lock, self._conn() as c:
            c.executemany(_UPSERT_SQL, params)

    def update_kev_full(self, kev_records):
        """Atomic full-replace of KEV status and metadata.

        kev_records: dict {cve_id: kev_metadata_dict} from enrich.fetch_kev().
        Resets ALL kev flags to 0, then sets 1 + full metadata for each KEV
        entry found in our DB. Returns count of KEV CVEs matched in DB.
        """
        matched = 0
        with self.lock, self._conn() as c:
            c.execute("""UPDATE cve SET kev=0, kev_date_added=NULL,
                kev_vendor=NULL, kev_product=NULL, kev_vuln_name=NULL,
                kev_due_date=NULL, kev_required_action=NULL,
                kev_ransomware=NULL, kev_notes=NULL""")
            for cve_id, meta in kev_records.items():
                r = c.execute("""UPDATE cve SET kev=1, kev_date_added=?,
                    kev_vendor=?, kev_product=?, kev_vuln_name=?,
                    kev_due_date=?, kev_required_action=?,
                    kev_ransomware=?, kev_notes=? WHERE id=?""",
                    (meta.get("dateAdded"), meta.get("vendorProject"),
                     meta.get("product"), meta.get("vulnerabilityName"),
                     meta.get("dueDate"), meta.get("requiredAction"),
                     meta.get("knownRansomwareCampaignUse"), meta.get("notes"),
                     cve_id))
                matched += r.rowcount
        return matched

    # ── Read ─────────────────────────────────────────────────────────────────

    def recent(self, limit=100):
        with self._conn() as c:
            rows = c.execute("""SELECT id,cwes,cvss,severity,kev,epss,epss_percentile,
                mapped_count,framework_count,first_seen,description,mapping,
                kev_vendor,kev_product,kev_vuln_name,kev_due_date,
                kev_required_action,kev_ransomware,kev_date_added
                FROM cve ORDER BY first_seen DESC,id DESC LIMIT ?""",
                (limit,)).fetchall()
        return [dict(r) for r in rows]

    def recent_detailed(self, limit=100):
        with self._conn() as c:
            rows = c.execute("SELECT * FROM cve ORDER BY first_seen DESC,id DESC LIMIT ?",
                             (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get(self, cve_id):
        with self._conn() as c:
            r = c.execute("SELECT * FROM cve WHERE id=?", (cve_id,)).fetchone()
        return dict(r) if r else None

    def count(self):
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM cve").fetchone()[0]

    def get_kv(self, k, default=None):
        with self._conn() as c:
            r = c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return r[0] if r else default

    def set_kv(self, k, v):
        with self.lock, self._conn() as c:
            c.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                      (k, v))

    def backlog_ids(self):
        with self._conn() as c:
            rows = c.execute("""SELECT id FROM cve
                WHERE cwes IS NULL
                   OR cwes = '[]'
                   OR cwes = 'null'
                   OR cwes LIKE '%NVD-CWE-Other%'
                   OR cwes LIKE '%NVD-CWE-noinfo%'
                ORDER BY backlog_checked ASC NULLS FIRST,
                         last_modified DESC""").fetchall()
        return [r["id"] for r in rows]

    def touch_backlog_checked(self, cve_id):
        now = dt.datetime.utcnow().isoformat()
        with self._conn() as c:
            c.execute("UPDATE cve SET backlog_checked=? WHERE id=?", (now, cve_id))
