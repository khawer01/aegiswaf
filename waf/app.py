"""
AegisWAF web server.

 * Every normal URL  -> goes through the WAF engine -> forwarded to YOUR website (or blocked)
 * /__waf/...        -> the security dashboard + its JSON API (login required)
"""
import csv
import functools
import io
import os
import re
import threading
import time
from urllib.parse import urlsplit

import requests
from flask import (Flask, Response, jsonify, redirect, render_template, request, send_from_directory,
                   session, url_for)
from requests.adapters import HTTPAdapter

import config
from waf import explain as X
from waf import rules as R
from waf import simulator, storage
from waf.engine import LEARNABLE, RequestInfo, get_engine
from waf.ml import detector

HERE = os.path.dirname(os.path.abspath(__file__))
DASH = os.path.join(os.path.dirname(HERE), "dashboard")
P = config.ADMIN_PREFIX

app = Flask(__name__, template_folder=os.path.join(DASH, "templates"), static_folder=None)
app.secret_key = config.SECRET_KEY
app.json.sort_keys = False
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

upstream = requests.Session()
upstream.mount("http://", HTTPAdapter(pool_connections=20, pool_maxsize=100))
upstream.mount("https://", HTTPAdapter(pool_connections=20, pool_maxsize=100))

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "content-length", "content-encoding", "host"}
LEAK_PATTERNS = re.compile(
    r"(you have an error in your sql syntax|sqlite3?\.operationalerror|sqlstate\[|ora-\d{5}|pg::syntaxerror|"
    r"unclosed quotation mark|mysql_fetch|warning: mysqli?_|odbc drivers error|traceback \(most recent call last\)|"
    r"at [\w.$]+\([\w]+\.java:\d+\)|fatal error: uncaught|stack trace:|microsoft ole db provider)", re.I)

START_TIME = time.time()


def engine():
    return get_engine()


# =====================================================================  helpers
def client_ip():
    if config.TRUST_PROXY_HEADERS:
        cf = request.headers.get("CF-Connecting-IP")
        if cf:
            return cf.strip()
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[-1].strip()
        xr = request.headers.get("X-Real-IP")
        if xr:
            return xr.strip()
    return request.remote_addr or "0.0.0.0"


def is_sim():
    return request.headers.get("X-Aegis-Sim") == simulator.SIM_TOKEN


def login_required(fn):
    @functools.wraps(fn)
    def wrap(*a, **kw):
        if not session.get("admin"):
            if request.path.startswith(P + "/api/"):
                return jsonify({"error": "login required"}), 401
            return redirect(url_for("admin_login"))
        return fn(*a, **kw)
    return wrap


def blocked_page(verdict, status=403):
    cat = R.CATEGORIES.get(verdict.get("category") or "", "Suspicious request")
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        resp = jsonify({"error": "Request blocked by AegisWAF", "incident": verdict["incident"], "reason": cat})
        resp.status_code = status
    else:
        html = render_template("blocked.html", incident=verdict["incident"], category=cat,
                               ip=client_ip(), when=time.strftime("%Y-%m-%d %H:%M:%S"), status=status)
        resp = Response(html, status=status, mimetype="text/html")
    resp.headers["X-Aegis-Incident"] = verdict["incident"]
    return resp


def add_security_headers(resp):
    if engine().settings.get("security_headers"):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        resp.headers["X-Protected-By"] = "AegisWAF"
        resp.headers.pop("Server", None)
        resp.headers.pop("X-Powered-By", None)
    return resp


# =====================================================================  reverse proxy
def forward(req_info):
    s = engine().settings
    base = (s.get("upstream_url") or config.UPSTREAM_URL).rstrip("/")
    target = base + request.full_path if request.query_string else base + request.path
    up = urlsplit(base)
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP and k.lower() != "x-aegis-sim"}
    headers["Host"] = up.netloc
    headers["X-Forwarded-For"] = req_info.ip
    headers["X-Forwarded-Proto"] = request.scheme
    headers["X-Forwarded-Host"] = request.host
    headers["Accept-Encoding"] = "identity"
    r = upstream.request(request.method, target, headers=headers, data=req_info.body,
                         allow_redirects=False, timeout=30)
    body = r.content
    out_headers = []
    for k, v in r.raw.headers.items():
        if k.lower() in HOP:
            continue
        if k.lower() == "location" and v.startswith(base):
            v = v[len(base):] or "/"
        out_headers.append((k, v))
    return r.status_code, out_headers, body


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "DEBUG", "TRACK"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "DEBUG", "TRACK"])
def proxy(path):
    eng = engine()
    raw_path = request.environ.get("RAW_URI") or request.environ.get("REQUEST_URI") or request.path
    raw_path = raw_path.split("?", 1)[0] or request.path
    req_info = RequestInfo(request.method, raw_path, request.query_string.decode("latin-1"),
                           dict(request.headers), request.get_data(cache=True), client_ip())
    verdict = eng.inspect(req_info)

    if verdict["action"] == "blocked":
        eid = eng.record(req_info, verdict, 403)
        resp = blocked_page(verdict)
        if is_sim():
            resp.headers["X-Aegis-Event"] = str(eid)
        return add_security_headers(resp)

    try:
        status, headers, body = forward(req_info)
    except requests.RequestException:
        eid = eng.record(req_info, verdict, 502)
        resp = Response(render_template("offline.html", upstream=eng.settings.get("upstream_url")), 502)
        if is_sim():
            resp.headers["X-Aegis-Event"] = str(eid)
        return add_security_headers(resp)

    # response inspection: stop database errors / stack traces leaking to attackers
    ctype = dict((k.lower(), v) for k, v in headers).get("content-type", "")
    if eng.settings.get("response_inspection") and eng.settings.get("mode") != "off" and \
            any(t in ctype for t in ("html", "json", "text")) and body:
        m = LEAK_PATTERNS.search(body[:200000].decode("utf-8", "ignore"))
        if m:
            verdict["matches"].append({"rule_id": 960100, "category": "leak", "category_name": R.CATEGORIES["leak"],
                                       "name": "Response leaked a database error / stack trace", "severity": "high",
                                       "score": R.HIGH, "location": "response", "matched": m.group(0)[:120]})
            verdict["score"] += R.HIGH
            if not verdict["category"]:
                verdict["category"] = "leak"
            if eng.settings.get("mode") == "block":
                verdict["action"] = "blocked"
                eid = eng.record(req_info, verdict, 500)
                resp = Response(render_template("offline.html", upstream=None, leak=True), 500)
                if is_sim():
                    resp.headers["X-Aegis-Event"] = str(eid)
                return add_security_headers(resp)

    eid = eng.record(req_info, verdict, status)
    resp = Response(body, status=status)
    for k, v in headers:
        resp.headers.add(k, v)
    if verdict["action"] == "monitored":
        resp.headers["X-Aegis-Warning"] = verdict["incident"]
    if is_sim():
        resp.headers["X-Aegis-Event"] = str(eid)
    return add_security_headers(resp)


# =====================================================================  dashboard pages
@app.route(P + "/static/<path:fn>")
def admin_static(fn):
    return send_from_directory(os.path.join(DASH, "static"), fn)


@app.route(P + "/login", methods=["GET", "POST"])
def admin_login():
    err = None
    if request.method == "POST":
        if request.form.get("username") == config.ADMIN_USERNAME and request.form.get("password") == config.ADMIN_PASSWORD:
            session["admin"] = True
            return redirect(P + "/")
        err = "Wrong username or password"
        time.sleep(0.6)
    return render_template("login.html", error=err, prefix=P)


@app.route(P + "/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route(P)
@app.route(P + "/")
@login_required
def dashboard():
    return render_template("dashboard.html", prefix=P)


# =====================================================================  API
api = P + "/api"


@app.route(api + "/stats")
@login_required
def api_stats():
    window = int(request.args.get("window", 3600))
    st = storage.stats(window)
    st["uptime"] = round(time.time() - START_TIME)
    st["mode"] = engine().settings.get("mode")
    st["ai_ready"] = detector.is_ready()
    st["ai_enabled"] = engine().settings.get("ml_enabled")
    st["rules_enabled"] = sum(1 for r in engine().rules if r.enabled)
    st["rules_total"] = len(engine().rules)
    st["banned"] = len(storage.ip_list("black"))
    st["upstream"] = engine().settings.get("upstream_url")
    return jsonify(st)


@app.route(api + "/events")
@login_required
def api_events():
    a = request.args
    kw = dict(action=a.get("action") or None, category=a.get("category") or None, search=a.get("search") or None,
              only_threats=a.get("threats") == "1")
    rows = storage.query_events(since_id=int(a.get("since_id", 0)) or None, ip=a.get("ip") or None,
                                limit=min(int(a.get("limit", 50)), 500), offset=int(a.get("offset", 0)), **kw)
    return jsonify({"events": rows, "total": storage.count_events(**kw)})


@app.route(api + "/event/<int:eid>")
@login_required
def api_event(eid):
    ev = storage.get_event(eid)
    if not ev:
        return jsonify({"error": "not found"}), 404
    ev["explanation"] = X.explain(ev)
    return jsonify(ev)


@app.route(api + "/event/<int:eid>/label", methods=["POST"])
@login_required
def api_label(eid):
    """Analyst feedback: confirm attack / mark false positive -> becomes AI training data."""
    label = (request.json or {}).get("label")
    ev = storage.get_event(eid)
    if not ev or label not in ("attack", "benign"):
        return jsonify({"error": "bad request"}), 400
    storage.label_event(eid, label)
    text = detector.ml_text(ev["path"], ev["query"], ev["body"])
    if label == "benign":
        storage.add_learned_sample(text, "benign", "analyst:false-positive")
    else:
        cls = LEARNABLE.get(ev["category"]) or (ev["ml_label"] if ev.get("ml_label") in LEARNABLE.values() else None)
        if cls:
            storage.add_learned_sample(text, cls, "analyst:confirmed")
    return jsonify({"ok": True, "learned": storage.learned_count()})


@app.route(api + "/events/export.csv")
@login_required
def api_export():
    rows = storage.query_events(limit=10000, only_threats=request.args.get("threats") == "1")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "time", "ip", "method", "path", "query", "action", "status", "score", "category",
                "rules", "ai_probability", "ai_label", "incident"])
    for e in rows:
        w.writerow([e["id"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["ip"], e["method"],
                    e["path"], e["query"], e["action"], e["status"], e["score"], e["category"],
                    " | ".join(m["name"] for m in e["matches"]), e["ml_prob"], e["ml_label"], e["incident"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=aegiswaf-logs.csv"})


@app.route(api + "/events/clear", methods=["POST"])
@login_required
def api_clear():
    storage.clear_events()
    return jsonify({"ok": True})


@app.route(api + "/settings", methods=["GET", "POST"])
@login_required
def api_settings():
    if request.method == "POST":
        new = request.json or {}
        clean = {}
        for k, v in new.items():
            if k not in config.DEFAULT_SETTINGS:
                continue
            d = config.DEFAULT_SETTINGS[k]
            try:
                clean[k] = type(d)(v) if not isinstance(d, bool) else bool(v)
            except (TypeError, ValueError):
                continue
        if clean.get("mode") and clean["mode"] not in ("block", "monitor", "off"):
            clean.pop("mode")
        storage.save_settings(clean)
        engine().reload()
    return jsonify(engine().settings)


@app.route(api + "/settings/reset", methods=["POST"])
@login_required
def api_settings_reset():
    storage.reset_settings()
    engine().reload()
    return jsonify(engine().settings)


@app.route(api + "/rules")
@login_required
def api_rules():
    hits = {}
    for row in storage.conn().execute(
            "SELECT matches FROM events WHERE action != 'allowed' ORDER BY id DESC LIMIT 3000"):
        for m in (__import__("json").loads(row["matches"] or "[]")):
            hits[m["rule_id"]] = hits.get(m["rule_id"], 0) + 1
    out = []
    for r in engine().rules:
        d = r.to_dict()
        d["hits"] = hits.get(r.id, 0)
        out.append(d)
    return jsonify({"rules": out, "categories": R.CATEGORIES})


@app.route(api + "/rules/<int:rid>/toggle", methods=["POST"])
@login_required
def api_rule_toggle(rid):
    enabled = bool((request.json or {}).get("enabled"))
    storage.set_rule_state(rid, enabled)
    engine().reload()
    return jsonify({"ok": True})


@app.route(api + "/rules/category/<cat>", methods=["POST"])
@login_required
def api_rule_category(cat):
    enabled = bool((request.json or {}).get("enabled"))
    for r in engine().rules:
        if r.category == cat:
            storage.set_rule_state(r.id, enabled)
    engine().reload()
    return jsonify({"ok": True})


@app.route(api + "/rules/custom", methods=["POST"])
@login_required
def api_rule_add():
    d = request.json or {}
    try:
        re.compile(d.get("pattern", ""))
    except re.error as e:
        return jsonify({"error": f"Invalid regex: {e}"}), 400
    if not d.get("pattern") or not d.get("name"):
        return jsonify({"error": "name and pattern are required"}), 400
    rid = storage.add_custom_rule(d.get("category", "custom"), d["name"], int(d.get("severity", 5)), d["pattern"],
                                  d.get("targets") or ["args", "body", "path"])
    R.CATEGORIES.setdefault("custom", "Custom Rule")
    engine().reload()
    return jsonify({"ok": True, "id": rid})


@app.route(api + "/rules/custom/<int:rid>", methods=["DELETE"])
@login_required
def api_rule_delete(rid):
    storage.delete_custom_rule(rid)
    engine().reload()
    return jsonify({"ok": True})


@app.route(api + "/rules/test", methods=["POST"])
@login_required
def api_rule_test():
    from waf.normalizer import normalize
    d = request.json or {}
    try:
        rx = re.compile(d.get("pattern", ""), re.I | re.S)
    except re.error as e:
        return jsonify({"error": str(e)}), 400
    norm, _ = normalize(d.get("sample", ""))
    m = rx.search(norm)
    return jsonify({"match": bool(m), "matched": m.group(0) if m else None, "normalized": norm})


@app.route(api + "/ips", methods=["GET", "POST"])
@login_required
def api_ips():
    if request.method == "POST":
        d = request.json or {}
        ip = (d.get("ip") or "").strip()
        if not ip or d.get("kind") not in ("black", "white"):
            return jsonify({"error": "ip and kind required"}), 400
        storage.set_ip(ip, d["kind"], d.get("reason") or "Manual", int(d["seconds"]) if d.get("seconds") else None)
        engine().reload()
    return jsonify({"ips": storage.ip_list()})


@app.route(api + "/ips/<path:ip>", methods=["DELETE"])
@login_required
def api_ip_delete(ip):
    storage.remove_ip(ip)
    engine().rate.reset(ip)
    engine().reload()
    return jsonify({"ok": True})


@app.route(api + "/ip/<path:ip>")
@login_required
def api_ip_profile(ip):
    c = storage.conn()
    row = c.execute("SELECT COUNT(*) total, SUM(action!='allowed') threats, MIN(ts) first, MAX(ts) last "
                    "FROM events WHERE ip = ?", (ip,)).fetchone()
    cats = [dict(r) for r in c.execute("SELECT category, COUNT(*) n FROM events WHERE ip=? AND action!='allowed' "
                                       "GROUP BY category ORDER BY n DESC", (ip,))]
    listed = [x for x in storage.ip_list() if x["ip"] == ip]
    return jsonify({"ip": ip, **dict(row), "categories": cats, "listed": listed[0] if listed else None,
                    "recent": storage.query_events(ip=ip, limit=15)})


# ---------------- simulator / test lab
@app.route(api + "/simulate", methods=["POST"])
@login_required
def api_simulate():
    name = (request.json or {}).get("scenario", "sqli")
    if name not in simulator.scenarios(engine().settings) and name != "campaign":
        return jsonify({"error": "unknown scenario"}), 400
    return jsonify(simulator.run_scenario(name, engine().settings))


@app.route(api + "/scenarios")
@login_required
def api_scenarios():
    sc = simulator.scenarios(engine().settings)
    return jsonify({k: {"title": v[0], "count": len(v[1]),
                        "examples": [r["query"] or r["body"] or r["ua"] or r["path"] for r in v[1][:3]]}
                    for k, v in sc.items()})


@app.route(api + "/custom-request", methods=["POST"])
@login_required
def api_custom_request():
    d = request.json or {}
    return jsonify(simulator.custom_request(d.get("method", "GET"), d.get("path", "/"), d.get("query", ""),
                                            d.get("body", ""), d.get("ctype", ""), d.get("ua"), d.get("ip")))


@app.route(api + "/testlab", methods=["GET", "POST"])
@login_required
def api_testlab():
    if request.method == "POST":
        started = simulator.run_lab()
        return jsonify({"started": started})
    lab = dict(simulator.LAB)
    return jsonify(lab)


@app.route(api + "/evaluation")
@login_required
def api_evaluation():
    import json
    try:
        with open(os.path.join(config.DATA_DIR, "evaluation.json")) as f:
            return jsonify(json.load(f))
    except (OSError, ValueError):
        return jsonify({})


# ---------------- AI center
TRAIN = {"running": False, "log": [], "started": None, "finished": None, "error": None}


@app.route(api + "/ai")
@login_required
def api_ai():
    return jsonify({"info": detector.info(), "history": storage.model_history(),
                    "learned": storage.learned_count(), "training": TRAIN,
                    "settings": {k: engine().settings[k] for k in ("ml_enabled", "ml_block_confidence",
                                                                     "ml_suspect_confidence", "auto_learn")}})


@app.route(api + "/ai/learned")
@login_required
def api_ai_learned():
    return jsonify(storage.learned_samples()[:200])


@app.route(api + "/ai/analyze", methods=["POST"])
@login_required
def api_ai_analyze():
    text = (request.json or {}).get("text", "")
    path, _, query = text.partition("?")
    if not path.startswith("/"):
        path, query = "/", f"input={text}"
    from waf.normalizer import normalize
    norm, ev = normalize(text)
    res = detector.predict(detector.ml_text(path, query))
    res["normalized"] = norm[:400]
    res["evasions"] = ev
    return jsonify(res)


def retrain_job():
    from waf.ml.train import train
    try:
        samples = [(s["text"], s["label"]) for s in storage.learned_samples()]
        model, metrics = train(learned=samples, progress=lambda m: TRAIN["log"].append(m))
        detector.swap(model, metrics)
        storage.add_model_history(metrics["version"], metrics, metrics["train_samples"], metrics["learned_samples"],
                                  "Retrained from dashboard")
    except Exception as e:  # pragma: no cover
        TRAIN["error"] = str(e)
        TRAIN["log"].append(f"ERROR: {e}")
    finally:
        TRAIN["running"] = False
        TRAIN["finished"] = time.time()


@app.route(api + "/ai/retrain", methods=["POST"])
@login_required
def api_ai_retrain():
    if TRAIN["running"]:
        return jsonify({"started": False})
    TRAIN.update(running=True, log=[], started=time.time(), finished=None, error=None)
    threading.Thread(target=retrain_job, daemon=True).start()
    return jsonify({"started": True})


# =====================================================================  startup
def startup():
    storage.init()
    if not detector.load():
        print("[AegisWAF] No AI model found, training one now (about 10 seconds) ...")
        from waf.ml.train import train
        model, metrics = train()
        detector.swap(model, metrics)
        storage.add_model_history(metrics["version"], metrics, metrics["train_samples"], 0, "Initial model")
    elif not storage.model_history():
        m = detector.info()
        storage.add_model_history(m.get("version", "v1"), m, m.get("train_samples", 0), 0, "Initial model")
    simulator.load_lab()
    get_engine()
