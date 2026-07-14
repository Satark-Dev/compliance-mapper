"""Satark AI — CVE/CWE Compliance Mapper. Entry point: starts poller + web server."""
import os, sys, json, threading, webbrowser, time

def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))

def _parse_bool(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value, default):
    if value is None or value == "":
        return default
    try:
        return int(value)
    except ValueError:
        return default


def load_config():
    cfg = {"port": 8765, "poll_interval_minutes": 30, "nvd_api_key": "",
           "enable_kev_epss": True, "autostart_poller": True,
           "open_browser": True,
           "backlog_scan_interval_minutes": 30,
           "backlog_batch_size": 50, "autostart_backlog_scanner": True}

    env = os.environ
    cfg["port"] = _parse_int(env.get("PORT"), cfg["port"])
    cfg["poll_interval_minutes"] = _parse_int(env.get("POLL_INTERVAL_MINUTES"), cfg["poll_interval_minutes"])
    cfg["nvd_api_key"] = env.get("NVD_API_KEY", cfg["nvd_api_key"])
    cfg["enable_kev_epss"] = _parse_bool(env.get("ENABLE_KEV_EPSS"), cfg["enable_kev_epss"])
    cfg["autostart_poller"] = _parse_bool(env.get("AUTOSTART_POLLER"), cfg["autostart_poller"])
    cfg["open_browser"] = _parse_bool(env.get("OPEN_BROWSER"), cfg["open_browser"])
    cfg["backlog_scan_interval_minutes"] = _parse_int(env.get("BACKLOG_SCAN_INTERVAL_MINUTES"), cfg["backlog_scan_interval_minutes"])
    cfg["backlog_batch_size"] = _parse_int(env.get("BACKLOG_BATCH_SIZE"), cfg["backlog_batch_size"])
    cfg["autostart_backlog_scanner"] = _parse_bool(env.get("AUTOSTART_BACKLOG_SCANNER"), cfg["autostart_backlog_scanner"])
    return cfg

def main():
    from satark.engine import Engine
    from satark.nvd_client import NVDClient
    from satark.store import Store
    from satark.scheduler import Poller
    from satark.server import create_app
    from satark.backlog_scanner import BacklogScanner
    from satark import enrich

    cfg = load_config()
    data_dir = os.path.join(app_dir(), "appdata")
    engine = Engine()
    store = Store(os.path.join(data_dir, "satark.db"))
    nvd = NVDClient(api_key=cfg["nvd_api_key"])
    poller = Poller(engine, nvd, store, enrich,
                    interval_min=cfg["poll_interval_minutes"],
                    use_enrich=cfg["enable_kev_epss"])
    backlog_scanner = BacklogScanner(
        engine, store,
        interval_min=cfg.get("backlog_scan_interval_minutes", 30),
        batch_size=cfg.get("backlog_batch_size", 50),
        nvd_api_key=cfg.get("nvd_api_key", ""))
    app = create_app(engine, store, nvd, poller,
                     nvd_api_key=cfg.get("nvd_api_key", ""),
                     backlog_scanner=backlog_scanner)

    if cfg["autostart_poller"]:
        poller.start()
    if cfg.get("autostart_backlog_scanner", True):
        backlog_scanner.start()

    url = f"http://127.0.0.1:{cfg['port']}/"
    print(f"\n  Satark AI Mapper running at {url}")
    print(f"  CWE corpus: {engine.stats()['n_cwes']} weaknesses | {engine.stats()['n_frameworks']} frameworks")
    print(f"  NVD API key: {'set' if cfg['nvd_api_key'] else 'NOT set (slower rate limit)'}\n")
    if cfg["open_browser"]:
        threading.Thread(target=lambda: (time.sleep(1.2), webbrowser.open(url)), daemon=True).start()

    try:
        from waitress import serve
        serve(app, host="127.0.0.1", port=cfg["port"])
    except ImportError:
        app.run(host="127.0.0.1", port=cfg["port"], threaded=True)

if __name__ == "__main__":
    main()
