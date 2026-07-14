"""Flask server: dashboard + JSON API + on-demand lookup + Excel export."""
import os, io, json, sys
from flask import Flask, jsonify, request, send_file, Response
from satark import sources

def _web_dir():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, "satark", "web")
        if os.path.isdir(p): return p
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

def create_app(engine, store, nvd, poller, nvd_api_key="",
               backlog_scanner=None):
    app = Flask(__name__, static_folder=None)
    WEB = _web_dir()

    @app.route("/")
    def index():
        with open(os.path.join(WEB, "index.html"), encoding="utf-8") as f:
            return Response(f.read(), mimetype="text/html")

    @app.route("/api/status")
    def status():
        s = dict(poller.status)
        s["stored_cves"] = store.count()
        s["stats"] = engine.stats()
        return jsonify(s)

    @app.route("/api/frameworks")
    def frameworks():
        return jsonify({"frameworks": engine.frameworks,
                        "catalog": {fw: engine.catalog[fw] for fw in engine.frameworks}})

    @app.route("/api/lookup")
    def lookup():
        cwe = request.args.get("cwe"); cve = request.args.get("cve")
        if cwe:
            r = engine.resolve_cwe(cwe)
            return jsonify(r or {"error": f"{cwe} not found"}), (200 if r else 404)
        if cve:
            cve = cve.strip().upper()
            row = store.get(cve)
            if row:
                cwes_raw = json.loads(row["cwes"]) if isinstance(row["cwes"], str) else row["cwes"]
                cwe_ids = [engine.norm_cwe(c) for c in cwes_raw if engine.norm_cwe(c)]
                normalized = engine.normalize_cwes(cwe_ids)
                resolved = engine.resolve_cwes([f"CWE-{c}" for c in normalized])
                return jsonify({"cve": cve, "cwes": [f"CWE-{c}" for c in normalized],
                                "cvss": row["cvss"], "severity": row["severity"],
                                "kev": bool(row["kev"]), "epss": row["epss"],
                                "mapping": resolved["mapping"],
                                "mapped_count": resolved["control_count"],
                                "framework_count": resolved["framework_count"],
                                "description": row["description"], "source": "cache"})
            rec = nvd.get_cve(cve)
            if not rec: return jsonify({"error": f"{cve} not found via NVD"}), 404
            res = engine.resolve_cwes(rec["cwes"])
            rec.update({"mapping": res["mapping"], "mapped_count": res["control_count"],
                        "framework_count": res["framework_count"], "kev": 0, "epss": None})
            store.upsert_cve(rec)
            return jsonify({"cve": cve, "cwes": rec["cwes"], "cvss": rec["cvss"],
                            "severity": rec["severity"], "mapping": res["mapping"],
                            "description": rec["description"], "source": "live"})
        return jsonify({"error": "pass ?cwe= or ?cve="}), 400

    @app.route("/api/dashboard")
    def dashboard():
        items = store.recent_detailed(int(request.args.get("limit", 200)))
        for item in items:
            item.pop("description", None)
            if isinstance(item.get("cwes"), str):
                try: item["cwes"] = json.loads(item["cwes"])
                except: item["cwes"] = []
            # CWE hierarchy normalization: drop parent CWEs when descendants present
            cwe_ids = []
            for cwe in item.get("cwes", []):
                cid = engine.norm_cwe(cwe)
                if cid:
                    cwe_ids.append(cid)
            normalized = engine.normalize_cwes(cwe_ids)
            # Rebuild mapping and cwe_details from normalized set only
            resolved = engine.resolve_cwes([f"CWE-{c}" for c in normalized])
            item["cwes"] = [f"CWE-{c}" for c in normalized]
            item["mapping"] = resolved["mapping"]
            item["mapped_count"] = resolved["control_count"]
            item["framework_count"] = resolved["framework_count"]
            cwe_details = {}
            for cwe in item["cwes"]:
                r = engine.resolve_cwe(cwe)
                if r:
                    cwe_details[cwe] = {"name": r["name"], "family": r["family"],
                                         "mapping": r["mapping"]}
            item["cwe_details"] = cwe_details
        return jsonify({"items": items})

    @app.route("/api/feed")
    def feed():
        items = store.recent(int(request.args.get("limit", 100)))
        for item in items:
            cwes_raw = item.get("cwes")
            if isinstance(cwes_raw, str):
                try: cwes_raw = json.loads(cwes_raw)
                except: cwes_raw = []
            cwe_ids = [engine.norm_cwe(c) for c in cwes_raw if engine.norm_cwe(c)]
            normalized = engine.normalize_cwes(cwe_ids)
            resolved = engine.resolve_cwes([f"CWE-{c}" for c in normalized])
            item["cwes"] = [f"CWE-{c}" for c in normalized]
            item["mapping"] = resolved["mapping"]
            item["mapped_count"] = resolved["control_count"]
            item["framework_count"] = resolved["framework_count"]
        return jsonify({"items": items})

    @app.route("/api/poll-now", methods=["POST"])
    def poll_now():
        poller.run_once(); return jsonify({"ok": True, "status": poller.status})

    @app.route("/api/manage", methods=["GET"])
    def manage_get():
        cwes_by_family = {}
        for cid, c in engine.cwes.items():
            fam = c["family"]
            cwes_by_family.setdefault(fam, {})[cid] = {
                "name": c["name"],
                "consequences": c["consequences"],
                "mapping": c.get("mapping", {})
            }
        return jsonify({
            "frameworks": engine.frameworks,
            "catalog": engine.catalog,
            "cwes_by_family": cwes_by_family,
            "cwe_version": engine.d.get("meta", {}).get("cwe_version", "4.9")
        })

    @app.route("/api/manage/save", methods=["POST"])
    def manage_save():
        data = request.get_json(force=True)
        if not data or "meta" not in data or "catalog" not in data or "cwes" not in data:
            return jsonify({"error": "Invalid data structure"}), 400
        try:
            tmp = engine._path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            os.replace(tmp, engine._path)
            engine.reload()
            return jsonify({"ok": True, "frameworks": engine.frameworks})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/api/export")
    def export():
        from openpyxl import Workbook
        wb = Workbook(); ws = wb.active; ws.title = "CVE Mappings"
        ws.append(["CVE", "CWEs", "CVSS", "Severity", "KEV", "EPSS", "Framework", "Control ID", "Control", "Strength"])
        for row in store.recent_detailed(5000):
            cwes_raw = json.loads(row["cwes"]) if isinstance(row["cwes"], str) else (row["cwes"] or [])
            mp = json.loads(row["mapping"]) if isinstance(row["mapping"], str) else (row["mapping"] or {})
            base = [row["id"], ", ".join(cwes_raw), row["cvss"],
                    row["severity"], "Yes" if row["kev"] else "", row["epss"]]
            if not mp:
                ws.append(base + ["", "", "", ""])
            for fw, rows in mp.items():
                for cid, title, strength in rows:
                    ws.append(base + [fw, cid, title, strength])
        buf = io.BytesIO(); wb.save(buf); buf.seek(0)
        return send_file(buf, as_attachment=True, download_name="satark_cve_mappings.xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

    @app.route("/api/cve-lookup-sources")
    def cve_lookup_sources():
        """Multi-source CVE lookup: queries CIRCL, OSV, cvelist, Vulnrichment, NVD
        for CWE assignments with full provenance tracking.
        Handles NVD-backlogged CVEs that traditional lookup misses.
        """
        cve = request.args.get("cve", "").strip().upper()
        if not cve:
            return jsonify({"error": "pass ?cve=CVE-YYYY-XXXXX"}), 400
        result = sources.resolve_cwe_best(cve, api_key=nvd_api_key)
        if not result or not result.get("cwes"):
            return jsonify({
                "cve": cve,
                "cwes": [],
                "error": "No CWE data found from any source",
                "sources_consulted": result.get("sources_consulted", [])
            }), 404
        resolved = engine.resolve_cwes(result["cwes"])
        return jsonify({
            "cve": cve,
            "cwes": result["cwes"],
            "provenance": result["provenance"],
            "sources_consulted": result["sources_consulted"],
            "cvss": result.get("cvss"),
            "severity": result.get("severity"),
            "description": result.get("description", ""),
            "mapping": resolved["mapping"],
            "mapping_provenance": resolved.get("provenance", {}),
            "mapped_count": resolved["control_count"],
            "framework_count": resolved["framework_count"]
        })

    @app.route("/api/provenance")
    def provenance():
        """Browse provenance for a specific CWE/framework/control combo.
        ?cwe=79&framework=ISO%2027001:2022&control=A.8.2
        """
        cwe = request.args.get("cwe", "").strip()
        fw = request.args.get("framework", "").strip()
        ctl = request.args.get("control", "").strip()
        if cwe and fw and ctl:
            return jsonify(engine.get_provenance(cwe, fw, ctl))
        if cwe and fw:
            results = []
            cid = engine.norm_cwe(cwe)
            if cid and fw in engine.cwes.get(cid, {}).get("mapping", {}):
                for row in engine.cwes[cid]["mapping"][fw]:
                    ctl_id = row[0]
                    results.append({
                        "cwe": cid,
                        "framework": fw,
                        "control": ctl_id,
                        **engine.get_provenance(cid, fw, ctl_id)
                    })
            return jsonify(results)
        return jsonify({"error": "pass ?cwe=&framework=&control= (or ?cwe=&framework=)"}), 400

    @app.route("/api/sources-status")
    def sources_status():
        """Status of all available CVE sources."""
        return jsonify({
            "sources": {
                "cvelistV5": {"status": "available", "url": sources.CVELISTV5_RAW,
                              "priority": 1, "type": "CNA (CVE Project cvelistV5)"},
                "vulnrichment": {"status": "available", "url": sources.VULNRICHMENT_RAW,
                                 "priority": 2, "type": "ADP (CISA Vulnrichment)"},
                "nvd": {"status": "available", "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                        "priority": 3, "type": "NVD API 2.0"},
                "fkie": {"status": "available", "url": sources.FKIE_RAW,
                         "priority": 4, "type": "FKIE NVD Mirror"},
                "wpscan": {"status": "available", "url": sources.WPSCAN_API,
                           "priority": 5, "type": "CNA (WPScan - WordPress)"},
                "wordfence": {"status": "available", "url": sources.WORDFENCE_API,
                              "priority": 6, "type": "CNA (Wordfence - WordPress)"},
                "osv": {"status": "available", "url": sources.OSV_API,
                        "priority": 7, "type": "Google OSV"},
                "circl": {"status": "available", "url": sources.CIRCL_API,
                          "priority": 8, "type": "CIRCL Vulnerability-Lookup"}
            },
            "authoritative_mappings": {
                "heimdall": {"status": "loaded", "url": "https://github.com/mitre/heimdall_tools",
                             "nist_mappings": len(engine.heimdall_mappings)},
                "nist_olir": {"status": "loaded", "url": "https://csrc.nist.gov/projects/olir",
                              "note": "NIST OLIR SP 800-53 Rev 5 → ISO/IEC 27001:2022 crosswalk"},
                "nist_csf": {"status": "loaded", "url": "https://www.nist.gov/cyberframework",
                             "note": "NIST CSF 1.1 + Privacy Framework → SP 800-53 Rev 5"},
                "mitre_cwe_rest_api": {"status": "loaded", "url": "https://cwe-api.mitre.org/api/v1",
                                       "note": "MITRE CWE REST API for taxonomy mappings"},
                "owasp_asvs": {"status": "pending", "note": "OWASP ASVS 4.0.3 not yet downloaded"},
                "open_security_architecture": {"status": "pending", "note": "Open Security Architecture API not yet fetched"},
                "mitre_cis_cci": {"status": "pending", "note": "MITRE CIS-CCI mappings not yet downloaded"}
            }
        })

    if backlog_scanner is not None:
        @app.route("/api/backlog-scanner", methods=["GET"])
        def backlog_scanner_get():
            return jsonify(backlog_scanner.status)

        @app.route("/api/backlog-scanner/run", methods=["POST"])
        def backlog_scanner_run():
            backlog_scanner.run_once()
            return jsonify({"ok": True, "status": backlog_scanner.status})

        @app.route("/api/backlog-scanner/start", methods=["POST"])
        def backlog_scanner_start():
            backlog_scanner.start()
            return jsonify({"ok": True, "status": backlog_scanner.status})

        @app.route("/api/backlog-scanner/stop", methods=["POST"])
        def backlog_scanner_stop():
            backlog_scanner.stop()
            return jsonify({"ok": True, "status": backlog_scanner.status})

        @app.route("/api/backlog-scanner/backlog", methods=["GET"])
        def backlog_scanner_backlog():
            ids = store.backlog_ids()
            limit = int(request.args.get("limit", 50))
            return jsonify({"total": len(ids), "ids": ids[:limit]})

    @app.route("/api/cross-reference")
    def cross_reference():
        """
        Return full provenance chain for a CWE -> framework mapping.
        Query params:
          ?cwe=79                          -- all frameworks for this CWE
          ?cwe=79&framework=ISO+27001:2022 -- specific framework
          ?cwe=79&framework=ISO+27001:2022&control=A.8.28 -- specific control
        Response includes chain_legs, chain_confidence, weakest_leg_source.
        """
        cwe = request.args.get("cwe", "").strip()
        fw = request.args.get("framework", "").strip()
        ctl = request.args.get("control", "").strip()

        if not cwe:
            return jsonify({"error": "pass ?cwe=<id>"}), 400

        cid = engine.norm_cwe(cwe)
        if not cid:
            return jsonify({"error": f"CWE-{cwe} not found or Prohibited"}), 404

        result = {"cwe": f"CWE-{cid}", "chains": []}
        cwe_data = engine.cwes.get(cid, {})
        frameworks_to_check = [fw] if fw else list(cwe_data.get("mapping", {}).keys())

        for framework in frameworks_to_check:
            controls = cwe_data.get("mapping", {}).get(framework, [])
            if not controls:
                continue
            fw_chains = []
            for ctl_id, title, strength in controls:
                if ctl and ctl_id != ctl:
                    continue
                prov = engine.mapping_provenance.get((cid, framework, ctl_id), {})
                fw_chains.append({
                    "control_id": ctl_id,
                    "control_title": title,
                    "strength": strength,
                    "source": prov.get("source", "hand-curated"),
                    "source_name": prov.get("source_name", ""),
                    "source_url": prov.get("source_url", ""),
                    "confidence": prov.get("confidence"),
                    "chain_confidence": prov.get("chain_confidence"),
                    "chain_legs": prov.get("chain_legs", []),
                    "weakest_leg_source": prov.get("weakest_leg_source", ""),
                    "notes": prov.get("notes", ""),
                })
            if fw_chains:
                result["chains"].append({"framework": framework, "controls": fw_chains})

        if not result["chains"]:
            return jsonify({"error": "No mappings found"}), 404
        return jsonify(result)

    return app
