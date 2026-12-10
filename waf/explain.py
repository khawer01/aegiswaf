"""
Attack explainer: turns a log entry into a plain-English explanation
(what the attacker tried, how AegisWAF caught it, how to fix the app).
"""
from waf.rules import CATEGORIES

INFO = {
    "sqli": ("The attacker tried to inject SQL commands into a database query. If it worked they could read "
             "every user's password, bypass login, or delete tables.",
             "Use parameterized queries (prepared statements) and never build SQL by joining strings."),
    "nosqli": ("The attacker sent MongoDB query operators (like $ne / $gt) instead of normal values to trick the "
               "database into matching every record, often to bypass login.",
               "Validate that inputs are plain strings and strip keys starting with '$'."),
    "xss": ("The attacker tried to plant JavaScript in the page. Every visitor who opens it would run the "
            "attacker's code, which can steal session cookies and hijack accounts.",
            "Escape all output (HTML-encode), use a Content-Security-Policy, mark cookies HttpOnly."),
    "lfi": ("The attacker used '../' tricks or file wrappers to escape the web folder and read secret server "
            "files such as /etc/passwd or configuration files with passwords.",
            "Never pass user input to file paths; use an allow-list of file names."),
    "rfi": ("The attacker tried to make the server load and run a script from the attacker's own website.",
            "Disable remote includes and only allow known local files."),
    "cmdi": ("The attacker tried to chain operating-system commands (using ; | && or backticks) to run their own "
             "commands on the server, which could mean full server takeover.",
             "Never pass user input to a shell; use safe library calls with argument lists."),
    "ssrf": ("The attacker tried to make the server request internal addresses (localhost, cloud metadata "
             "169.254.169.254) to reach private services or steal cloud credentials.",
             "Allow-list destination domains and block private / link-local IP ranges."),
    "ssti": ("The attacker injected template code like {{7*7}}. If the server evaluates it, the attacker can read "
             "secrets and execute code on the server.",
             "Never render user input as a template; pass it as data only."),
    "log4shell": ("The attacker sent a ${jndi:...} string (Log4Shell, CVE-2021-44228). Vulnerable Java loggers "
                  "would download and run attacker code.",
                  "Upgrade Log4j to 2.17+ and disable JNDI lookups."),
    "xxe": ("The attacker sent XML that defines an external entity to read local files or reach internal systems.",
            "Disable DTDs and external entities in the XML parser."),
    "crlf": ("The attacker injected new-line characters to add fake HTTP headers (e.g. Set-Cookie) to the response.",
             "Strip \\r and \\n from any value placed in headers."),
    "scanner": ("This request came from an automated hacking / vulnerability scanning tool, which usually comes "
                "before a real attack.",
                "Keep blocking known scanner signatures; consider banning the IP."),
    "recon": ("The attacker probed for secret files (.env, .git, backups, admin panels) that often leak passwords "
              "or source code.",
              "Never deploy secret or backup files inside the web root."),
    "protocol": ("The request broke normal HTTP rules (strange method, oversized data or missing headers), "
                 "typical of attack tools.",
                 "Enforce strict request limits."),
    "ratelimit": ("This IP sent far more requests than a human could, which looks like a DoS/flooding attempt or "
                  "an automated tool. The IP was temporarily banned.",
                  "Keep rate limiting on; use a CDN for large-scale DDoS."),
    "bruteforce": ("This IP tried to log in many times in a short period, which is a password guessing "
                   "(brute force) attack.",
                   "Add account lockout, CAPTCHA and multi-factor authentication."),
    "blacklist": ("This IP is on the blacklist (banned manually or automatically for earlier attacks), so all its "
                  "requests are dropped.", "No action needed."),
    "ml": ("No exact signature matched, but the AI model recognised the request as malicious from its overall "
           "shape (unusual characters, keywords and structure). This is how disguised or new variants are caught.",
           "Review the request; if it is a real attack, mark it confirmed so the AI learns from it."),
    "leak": ("The website itself tried to send back a database error or stack trace. AegisWAF hid it so attackers "
             "can't learn about the internals.", "Turn off debug errors in production."),
}

EVASION_TEXT = {
    "double-url-encoding": "encoded the payload twice (%2527) to slip past simple filters",
    "hex-encoding": "hid characters as hex codes (\\x27)",
    "unicode-encoding": "hid characters as unicode escapes",
    "html-entity-encoding": "hid characters as HTML entities (&#60;)",
    "charcode-obfuscation": "built the payload from character codes (fromCharCode / CHAR())",
    "comment-obfuscation": "split keywords with SQL comments (UN/**/ION)",
    "base64-encoding": "hid the payload in Base64",
    "null-byte": "used a null byte to cut off file extensions",
    "mixed-case": "mixed upper/lower case (SeLeCt) to dodge case-sensitive filters",
}


def explain(ev):
    cat = ev.get("category") or "ml"
    what, fix = INFO.get(cat, INFO["ml"])
    lines = []
    if ev.get("action") == "allowed":
        head = "This request looked normal and was allowed through to the website."
        if ev.get("matches"):
            head += " A few weak signals were seen but the total risk score stayed below the block threshold."
        return {"headline": head, "what": "", "how": [], "fix": "", "evasion": "", "category": cat}
    verb = "blocked" if ev.get("action") == "blocked" else "flagged (monitor mode, not blocked)"
    headline = f"{CATEGORIES.get(cat, cat)} attempt {verb}. Risk score {ev.get('score', 0)}."
    for m in (ev.get("matches") or [])[:6]:
        loc = f" in {m['location']}" if m.get("location") else ""
        lines.append(f"[{m['severity'].upper()}] {m['name']}{loc}" + (f": “{m['matched'][:70]}”" if m.get("matched") else ""))
    if ev.get("ml_prob") is not None and ev["ml_prob"] >= 0.5:
        toks = ", ".join(f"“{t['token']}”" for t in (ev.get("ml_top") or [])[:5])
        lines.append(f"AI model: {ev['ml_prob'] * 100:.0f}% attack probability (type: {ev.get('ml_label')})"
                     + (f"; strongest clues {toks}" if toks else ""))
    ev_list = ev.get("evasions") or []
    evasion = ""
    if ev_list:
        evasion = "The attacker tried to disguise it: they " + "; ".join(EVASION_TEXT.get(e, e) for e in ev_list) + \
                  ". AegisWAF decoded every layer before checking."
    return {"headline": headline, "what": what, "how": lines, "fix": fix, "evasion": evasion, "category": cat}
