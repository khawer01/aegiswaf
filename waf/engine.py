"""
The WAF Engine: the "brain" that decides ALLOW or BLOCK for every request.

Pipeline (in order):
  1. IP whitelist / blacklist / temporary bans
  2. Rate limiting (DoS protection) and brute-force login protection
  3. Protocol checks (bad methods, huge URLs/bodies, missing User-Agent)
  4. Decode every input (URL, hex, unicode, HTML entities, base64 ...)
  5. Signature rules (SQLi, XSS, LFI, CMDi, SSRF, SSTI, XXE, Log4Shell ...)
  6. AI model judgement (catches disguised / unknown variants)
  7. Add up the anomaly score -> BLOCK if score >= threshold
  8. Auto-ban IPs that keep attacking; feed confirmed attacks to the AI (self-learning)
"""
import ipaddress
import re
import json
import threading
import time
import uuid
from collections import defaultdict, deque
from urllib.parse import parse_qsl, unquote

from waf import rules as R
from waf import storage
from waf.ml import detector
from waf.normalizer import normalize


class RequestInfo:
    """Plain description of an HTTP request (independent of Flask)."""

    def __init__(self, method="GET", path="/", query="", headers=None, body=b"", ip="0.0.0.0"):
        self.method = (method or "GET").upper()
        self.path = path or "/"
        self.query = query or ""
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.body = body or b""
        self.ip = ip
        self.ua = self.headers.get("user-agent", "")
        self.content_type = self.headers.get("content-type", "").lower()

    @property
    def body_text(self):
        try:
            return self.body.decode("utf-8", "replace")
        except AttributeError:
            return str(self.body)


class RateLimiter:
    def __init__(self):
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def hit(self, key, window, limit):
        now = time.time()
        with self.lock:
            dq = self.hits[key]
            dq.append(now)
            while dq and dq[0] < now - window:
                dq.popleft()
            return len(dq) > limit, len(dq)

    def reset(self, key=None):
        with self.lock:
            if key:
                self.hits.pop(key, None)
            else:
                self.hits.clear()


class Engine:
    def __init__(self):
        self.settings = {}
        self.rules = []
        self.rate = RateLimiter()
        self.brute = RateLimiter()
        self.attacks = RateLimiter()
        self.lock = threading.RLock()
        self._ip_cache = (0, {}, {})
        self.reload()

    # -------------------------------------------------------------- config
    def reload(self):
        with self.lock:
            self.settings = storage.get_settings()
            states = storage.rule_states()
            rules = R.builtin_rules()
            for cr in storage.custom_rules():
                try:
                    rules.append(R.Rule(cr["id"], cr["category"], cr["name"], int(cr["severity"]),
                                        json.loads(cr["targets"] or '["args","body","path"]'), cr["pattern"], custom=True))
                except Exception:  # bad regex -> skip
                    pass
            for r in rules:
                if r.id in states:
                    r.enabled = states[r.id]
            self.rules = rules
            self._ip_cache = (0, {}, {})

    def _ip_lists(self):
        ts, black, white = self._ip_cache
        if time.time() - ts > 2:
            black, white = {}, {}
            for row in storage.ip_list():
                (black if row["kind"] == "black" else white)[row["ip"]] = row
            self._ip_cache = (time.time(), black, white)
        return self._ip_cache[1], self._ip_cache[2]

    @staticmethod
    def _ip_match(ip, table):
        if ip in table:
            return table[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for key, row in table.items():
            if "/" in key:
                try:
                    if addr in ipaddress.ip_network(key, strict=False):
                        return row
                except ValueError:
                    continue
        return None

    # -------------------------------------------------------------- inputs
    def _collect_inputs(self, req):
        """Returns list of (target_type, location_name, raw_value)."""
        items = [("path", "path", unquote(req.path))]
        for k, v in parse_qsl(req.query, keep_blank_values=True):
            items.append(("args", f"query:{k}", v))
            items.append(("argnames", f"name:{k}", k))
        if not req.query.count("=") and req.query:
            items.append(("args", "query", req.query))
        body = req.body_text
        if body:
            ct = req.content_type
            if "application/x-www-form-urlencoded" in ct:
                for k, v in parse_qsl(body, keep_blank_values=True):
                    items.append(("args", f"body:{k}", v))
                    items.append(("argnames", f"name:{k}", k))
            elif "json" in ct:
                try:
                    self._walk_json(json.loads(body), "body", items)
                except ValueError:
                    items.append(("body", "body", body[:20000]))
            elif "multipart/form-data" in ct:
                items.append(("body", "body", body[:20000]))
            else:
                items.append(("body", "body", body[:20000]))
        if req.ua:
            items.append(("ua", "header:user-agent", req.ua))
        for h in ("referer", "x-forwarded-host", "x-api-version", "cookie", "accept-language", "x-forwarded-for", "authorization"):
            if req.headers.get(h):
                items.append(("headers", f"header:{h}", req.headers[h]))
        return items

    def _walk_json(self, obj, prefix, items, depth=0):
        if depth > 6:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                items.append(("argnames", f"name:{k}", str(k)))
                if isinstance(k, str) and k.startswith("$"):
                    items.append(("args", f"{prefix}.{k}", json.dumps({k: v})))
                self._walk_json(v, f"{prefix}.{k}", items, depth + 1)
        elif isinstance(obj, list):
            for i, v in enumerate(obj[:50]):
                self._walk_json(v, f"{prefix}[{i}]", items, depth + 1)
        elif obj is not None:
            items.append(("args", prefix, str(obj)))

    # -------------------------------------------------------------- main
    def inspect(self, req, record=True, learn=True):
        t0 = time.perf_counter()
        s = self.settings
        verdict = {
            "action": "allowed", "score": 0, "category": None, "matches": [], "evasions": [],
            "ml": None, "reason": "", "incident": uuid.uuid4().hex[:10].upper(),
        }
        matches = verdict["matches"]

        def add(rule_id, category, name, severity, location="", matched=""):
            matches.append({"rule_id": rule_id, "category": category,
                            "category_name": R.CATEGORIES.get(category, category), "name": name,
                            "severity": "critical" if severity >= 5 else R.SEVERITY_NAME.get(severity, "low"), "score": severity,
                            "location": location, "matched": (matched or "")[:160]})

        if s.get("mode") == "off":
            verdict["reason"] = "WAF disabled"
            return self._finish(req, verdict, t0, record, learn)

        black, white = self._ip_lists()
        if self._ip_match(req.ip, white):
            verdict["reason"] = "Whitelisted IP"
            return self._finish(req, verdict, t0, record, learn)

        banned = self._ip_match(req.ip, black)
        if banned:
            add(900100, "blacklist", f"Blacklisted IP ({banned.get('reason') or 'manual'})", R.CRITICAL * 2, "ip", req.ip)

        # ----- rate limit / DoS (static files like .js/.css/images don't count: one page load fetches dozens)
        if not banned and s.get("rate_limit_enabled") and not STATIC_RE.search(req.path):
            over, n = self.rate.hit(req.ip, float(s["rate_limit_window"]), int(s["rate_limit_requests"]))
            if over:
                add(900200, "ratelimit", f"Too many requests: {n} in {s['rate_limit_window']}s", R.CRITICAL * 2, "ip", req.ip)
                storage.set_ip(req.ip, "black", "Auto-ban: rate limit exceeded", int(s["rate_limit_ban_seconds"]))
                self._ip_cache = (0, {}, {})
                self.rate.reset(req.ip)

        # ----- brute force on login
        if s.get("bruteforce_enabled") and req.method == "POST":
            paths = [p.strip() for p in str(s.get("bruteforce_paths", "")).split(",") if p.strip()]
            if any(req.path.rstrip("/") == p.rstrip("/") for p in paths):
                over, n = self.brute.hit(req.ip + req.path, float(s["bruteforce_window"]), int(s["bruteforce_attempts"]))
                if over:
                    add(900300, "bruteforce", f"Brute force: {n} login attempts in {s['bruteforce_window']}s",
                        R.CRITICAL * 2, "path", req.path)

        # ----- protocol checks
        if req.method not in R.ALLOWED_METHODS:
            add(920100, "protocol", f"Disallowed HTTP method {req.method}", R.HIGH + 1, "method", req.method)
        full_url = req.path + ("?" + req.query if req.query else "")
        if len(full_url) > int(s.get("max_url_length", 2048)):
            add(920110, "protocol", "Request URL too long", R.MEDIUM, "url", f"{len(full_url)} chars")
        if len(req.body) > int(s.get("max_body_kb", 512)) * 1024:
            add(920120, "protocol", "Request body too large", R.MEDIUM, "body", f"{len(req.body)} bytes")
        if not req.ua.strip():
            add(920130, "protocol", "Missing User-Agent header", R.LOW, "header", "")
        if req.query.count("&") > 100:
            add(920140, "protocol", "Too many parameters", R.MEDIUM, "query", f"{req.query.count('&')} params")

        # ----- signature rules on decoded inputs
        seen = set()
        evasions = set()
        for target, loc, raw in self._collect_inputs(req):
            if not raw:
                continue
            norm, ev = normalize(raw)
            if target != "headers" and target != "ua":
                evasions.update(ev)
            for rule in self.rules:
                if not rule.enabled or rule.id in seen:
                    continue
                if target not in rule.targets:
                    continue
                m = rule.regex.search(norm)
                if m:
                    seen.add(rule.id)
                    add(rule.id, rule.category, rule.name, rule.severity, loc, m.group(0))
        verdict["evasions"] = sorted(evasions)
        if evasions and any(m["score"] >= R.HIGH for m in matches):
            add(920200, "protocol", "Evasion technique used: " + ", ".join(sorted(evasions)), R.LOW, "decoder", "")

        # ----- AI model
        ml_res = None
        if s.get("ml_enabled") and detector.is_ready():
            body = req.body_text if req.body else ""
            text = detector.ml_text(req.path, req.query, body)
            ml_res = detector.predict(text)
            ml_res["text"] = text[:500]
            verdict["ml"] = ml_res
            p = ml_res["prob"]
            guess = R.CATEGORIES.get(ml_res["attack_guess"], ml_res["attack_guess"])
            if p >= float(s["ml_block_confidence"]):
                add(950100, "ml", f"AI: {p * 100:.0f}% sure this is {guess}", R.CRITICAL, "ai-model",
                    ", ".join(t["token"] for t in ml_res["top"][:4]))
            elif p >= float(s["ml_suspect_confidence"]):
                add(950110, "ml", f"AI: suspicious ({p * 100:.0f}%), looks like {guess}", R.MEDIUM, "ai-model",
                    ", ".join(t["token"] for t in ml_res["top"][:4]))

        # ----- decision
        score = sum(m["score"] for m in matches)
        verdict["score"] = score
        if matches:
            # main category = highest scoring non-ML match, else ML guess
            non_ml = [m for m in matches if m["category"] not in ("ml", "protocol")] or \
                     [m for m in matches if m["category"] != "ml"]
            if non_ml:
                verdict["category"] = max(non_ml, key=lambda m: m["score"])["category"]
            if not non_ml or (verdict["category"] == "protocol" and any(m["category"] == "ml" for m in matches)):
                verdict["category"] = "ml"
        threshold = int(s.get("block_threshold", 5))
        if score >= threshold:
            verdict["action"] = "blocked" if s.get("mode") == "block" else "monitored"
            names = [m["name"] for m in sorted(matches, key=lambda m: -m["score"])[:3]]
            verdict["reason"] = "; ".join(names)
            self._after_attack(req, verdict, ml_res, learn)
        elif matches:
            verdict["reason"] = f"Low-risk signals only (score {score} < {threshold})"
        return self._finish(req, verdict, t0, record, learn)

    def _after_attack(self, req, verdict, ml_res, learn):
        s = self.settings
        cat = verdict["category"]
        if cat in ("blacklist", "ratelimit"):
            return
        # auto-ban repeat attackers
        if s.get("autoban_enabled"):
            over, n = self.attacks.hit(req.ip, float(s["autoban_window"]), int(s["autoban_attacks"]) - 1)
            if over:
                storage.set_ip(req.ip, "black", f"Auto-ban: {n} attacks in {s['autoban_window']}s",
                               int(s["autoban_seconds"]))
                self._ip_cache = (0, {}, {})
                self.attacks.reset(req.ip)
                verdict["autobanned"] = True
        # self-learning: a request caught by a CRITICAL signature becomes a training example
        if learn and s.get("auto_learn") and ml_res is not None:
            crit = [m for m in verdict["matches"] if m["score"] >= R.CRITICAL and m["category"] in LEARNABLE]
            if crit:
                lab = LEARNABLE[crit[0]["category"]]
                storage.add_learned_sample(ml_res.get("text", ""), lab, "auto:signature")

    def _finish(self, req, verdict, t0, record, learn):
        verdict["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return verdict

    # -------------------------------------------------------------- logging
    def record(self, req, verdict, status):
        ml = verdict.get("ml") or {}
        ev = {
            "ts": time.time(), "ip": req.ip, "method": req.method, "path": req.path[:500],
            "query": req.query[:2000], "body": req.body_text[:2000] if req.body else "",
            "ua": req.ua[:300],
            "headers": {k: v[:200] for k, v in list(req.headers.items())[:25] if k not in ("cookie", "authorization")},
            "action": verdict["action"], "status": status, "score": verdict["score"],
            "category": verdict["category"], "matches": verdict["matches"], "evasions": verdict["evasions"],
            "ml_prob": ml.get("prob"), "ml_label": ml.get("attack_guess") if ml else None,
            "ml_top": ml.get("top", []), "latency_ms": verdict.get("latency_ms"), "incident": verdict["incident"],
        }
        return storage.add_event(ev)


STATIC_RE = re.compile(r"^/_next/static/|\.(js|mjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm)$", re.I)

# map WAF categories -> AI classes (what the AI can learn)
LEARNABLE = {"sqli": "sqli", "nosqli": "sqli", "xss": "xss", "lfi": "lfi", "rfi": "lfi", "cmdi": "cmdi",
             "ssrf": "ssrf", "ssti": "ssti", "log4shell": "ssti", "xxe": "ssti"}

engine = None


def get_engine():
    global engine
    if engine is None:
        storage.init()
        detector.load()
        engine = Engine()
    return engine
