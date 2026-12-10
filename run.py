"""
Start AegisWAF.

    python run.py
    python run.py --upstream http://127.0.0.1:3000      (address of YOUR website)
    python run.py --port 8080

Then open:
    http://127.0.0.1:8080/          -> your website, protected by the WAF
    http://127.0.0.1:8080/__waf/    -> the security dashboard (admin / admin123)
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="AegisWAF - AI powered Web Application Firewall")
    ap.add_argument("--upstream", help="URL of the website to protect, e.g. http://127.0.0.1:3000")
    ap.add_argument("--port", type=int, help="port for the WAF (default 8080)")
    args = ap.parse_args()
    if args.port:
        config.WAF_PORT = args.port
    if args.upstream:
        config.UPSTREAM_URL = args.upstream
        config.DEFAULT_SETTINGS["upstream_url"] = args.upstream

    from waf import storage
    from waf.app import app, startup
    startup()
    if args.upstream:
        storage.save_settings({"upstream_url": args.upstream})
        from waf.engine import get_engine
        get_engine().reload()

    from waf.engine import get_engine
    up = get_engine().settings.get("upstream_url")
    print("\n" + "=" * 62)
    print("  AegisWAF is running")
    print(f"  Protected website : http://127.0.0.1:{config.WAF_PORT}/   ->  {up}")
    print(f"  Dashboard         : http://127.0.0.1:{config.WAF_PORT}{config.ADMIN_PREFIX}/")
    print(f"  Login             : {config.ADMIN_USERNAME} / {config.ADMIN_PASSWORD}")
    print("=" * 62 + "\n")

    from werkzeug.serving import run_simple
    run_simple(config.WAF_HOST, config.WAF_PORT, app, threaded=True, use_reloader=False, use_debugger=False)


if __name__ == "__main__":
    main()
