"""
Signature rules (the "known attack patterns").
Inspired by the OWASP Core Rule Set and the original WAFinity pattern list,
but rewritten to (1) run on DECODED input and (2) avoid false positives on
normal text such as "#", "--", "name=", "aws" that the original blocked.

Each rule adds an anomaly score: CRITICAL=5, HIGH=4, MEDIUM=3, LOW=2.
A request is blocked when its total score reaches the block threshold (default 5).
"""
import re

CRITICAL, HIGH, MEDIUM, LOW = 5, 4, 3, 2
SEVERITY_NAME = {5: "critical", 4: "high", 3: "medium", 2: "low"}

# Where a rule looks:  path, args (query + form/json values), body (raw), ua, headers
A = ("args", "body", "path")      # all user input
ARGS = ("args", "body")

CATEGORIES = {
    "sqli": "SQL Injection",
    "xss": "Cross-Site Scripting (XSS)",
    "lfi": "Path Traversal / File Inclusion",
    "rfi": "Remote File Inclusion",
    "cmdi": "Command Injection",
    "ssrf": "Server-Side Request Forgery",
    "xxe": "XML External Entity (XXE)",
    "ssti": "Template Injection (SSTI)",
    "log4shell": "Log4Shell / JNDI Injection",
    "nosqli": "NoSQL Injection",
    "crlf": "CRLF / Header Injection",
    "scanner": "Scanner / Malicious Bot",
    "recon": "Sensitive File Probe",
    "protocol": "Protocol Violation",
    "ratelimit": "Rate Limit / DoS",
    "bruteforce": "Brute Force Login",
    "blacklist": "Blacklisted IP",
    "ml": "AI-Detected Anomaly",
    "leak": "Data Leakage",
}

_RAW_RULES = [
    # ---------------- SQL Injection ----------------
    (942100, "sqli", "UNION-based SQL injection", CRITICAL, A,
     r"\bunion\b[\s(]*(all|distinct)?[\s(]*\bselect\b"),
    (942110, "sqli", "Boolean tautology (e.g. ' OR 1=1)", CRITICAL, A,
     r"['\"`)]\s*(or|and|\|\||&&)\s*[('\"`]*\s*[\w'\"]+\s*[('\"`]*\s*(=|<>|!=|like|>|<)\s*[('\"`]*\s*[\w'\"]+"),
    (942111, "sqli", "Numeric tautology (e.g. 1 OR 1=1)", CRITICAL, A,
     r"\b\d+\s+(or|and)\s+(\d+)\s*=\s*\2\b"),
    (942112, "sqli", "Tautology with TRUE/NOT", HIGH, A,
     r"['\"]\s*(or|and)\s+(true|false|not\s+\w+)\b"),
    (942120, "sqli", "Quote followed by SQL comment terminator", CRITICAL, A,
     r"['\"`]\s*\)?\s*(--(\s|$|[-+])|#(\s|$)|/\*|;\s*--|;\s*$)"),
    (942130, "sqli", "Stacked query (; DROP / DELETE / EXEC ...)", CRITICAL, A,
     r";\s*(drop|delete|insert|update|truncate|alter|create|shutdown|exec|execute|declare|grant)\b"),
    (942140, "sqli", "Time-based blind SQL injection", CRITICAL, A,
     r"\b(sleep\s*\(\s*\d|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay\b|dbms_lock\.sleep|randomblob\s*\()"),
    (942150, "sqli", "Database fingerprinting / schema enumeration", CRITICAL, A,
     r"(information_schema|sysobjects|syscolumns|sqlite_master|pg_catalog|mysql\.user|@@version|@@datadir|\bversion\s*\(\s*\)|\bdatabase\s*\(\s*\)|\buser\s*\(\s*\)|\bcurrent_user\b)"),
    (942160, "sqli", "SQL file read/write functions", CRITICAL, A,
     r"\b(load_file\s*\(|into\s+(out|dump)file|xp_cmdshell|sp_executesql|openrowset|utl_http)"),
    (942170, "sqli", "Error-based SQL injection functions", CRITICAL, A,
     r"\b(extractvalue|updatexml|exp\s*\(\s*~|floor\s*\(\s*rand|geometrycollection|polygon\s*\()\s*\("),
    (942180, "sqli", "SELECT ... FROM statement in input", HIGH, A,
     r"\bselect\b[\s\w\*,`'\"().@-]{1,80}\bfrom\b[\s`'\"]*[\w.]+"),
    (942190, "sqli", "SQL DML/DDL statement in input", HIGH, A,
     r"\b(insert\s+into|delete\s+from|drop\s+(table|database)|update\s+\w+\s+set|truncate\s+table|alter\s+table)\b"),
    (942200, "sqli", "ORDER BY / GROUP BY column probing", HIGH, A,
     r"['\")]\s*(order|group)\s+by\s+\d+|\bhaving\s+\d+\s*=\s*\d+"),
    (942210, "sqli", "SQL string concatenation / char tricks", MEDIUM, A,
     r"(\bconcat(_ws)?\s*\(|\bchar\s*\(\s*\d+\s*(,\s*\d+\s*)+\)|\bchr\s*\(\s*\d+\s*\)\s*\|\||0x[0-9a-f]{8,})"),
    (942220, "sqli", "Authentication bypass (admin'--)", CRITICAL, A,
     r"\b(admin|root|administrator)['\"]\s*(--|#|/\*|\))"),
    (942230, "sqli", "Conditional SQL injection (IF/CASE WHEN)", HIGH, A,
     r"\b(if\s*\(\s*\d+\s*[=<>]\s*\d+\s*,|case\s+when\s+.{1,40}\s+then\b|\bsubstring\s*\(.{1,40}\)\s*=\s*['\"]?\w)"),
    (942240, "sqli", "Quote + SQL keyword sequence", HIGH, A,
     r"[\w)]['\"]\s*\)?\s*;?\s*(union|select|insert|update|delete|drop|exec|having|order\s+by|group\s+by|and\s+\d|or\s+\d|and\s+\w+\s*\()\b"),

    # ---------------- XSS ----------------
    (941100, "xss", "Script tag injection", CRITICAL, A, r"<\s*/?\s*script\b"),
    (941110, "xss", "HTML event handler (onerror=, onload= ...)", CRITICAL, A,
     r"<[^>]*[\s/\"'+]on[a-z]{3,20}\s*=|\bon(error|load|mouseover|focus|click|toggle|begin|animationstart|pointerover|start|blur|mouseenter)\s*=\s*['\"]?\s*[\w(]"),
    (941120, "xss", "JavaScript/VBScript URI scheme", CRITICAL, A,
     r"(java|vb|live)\s*script\s*:|data\s*:\s*text/html|data\s*:\s*[\w/+-]*;base64"),
    (941130, "xss", "Dangerous HTML tag (iframe, object, embed, svg...)", HIGH, A,
     r"<\s*(iframe|frame|object|embed|applet|svg|math|base|meta|link|style|form|isindex|details|marquee|video|audio|body|img|input|xss)\b[^>]*>?"),
    (941140, "xss", "DOM access (document.cookie, window.location ...)", CRITICAL, A,
     r"\b(document\s*\.\s*(cookie|domain|write|location)|window\s*\.\s*(location|name)|localstorage|sessionstorage|\.innerhtml\s*=)"),
    (941150, "xss", "JavaScript execution function", HIGH, A,
     r"\b(alert|prompt|confirm|eval|settimeout|setinterval|execscript)\s*[(`]|\bfunction\s*\(\s*['\"].*['\"]\s*\)|constructor\s*\.\s*constructor|\bfromcharcode\s*\("),
    (941160, "xss", "srcdoc / formaction / CSS expression", HIGH, A,
     r"\b(srcdoc|formaction|xlink:href)\s*=|expression\s*\(|@import\s|-moz-binding"),
    (941170, "xss", "Encoded tag break-out", MEDIUM, A, r"['\"]\s*>\s*<\s*[a-z]+"),

    # ---------------- Path traversal / LFI ----------------
    (930100, "lfi", "Directory traversal (../)", CRITICAL, A, r"(\.\.[\\/]){1,}|[\\/]\.\.(?:[\\/]|$)|\.\.%2f|%c0%ae"),
    (930110, "lfi", "Access to sensitive OS file", CRITICAL, A,
     r"(/etc/(passwd|shadow|hosts|group|issue|hostname)|/proc/self/|c:\\windows\\|boot\.ini|win\.ini|system32|/var/log/|\.ssh/id_rsa|\.bash_history|web\.config)"),
    (930120, "lfi", "PHP / file stream wrapper", CRITICAL, A,
     r"\b(php|file|zip|phar|expect|glob|data|zlib|compress\.zlib)://"),

    # ---------------- RFI ----------------
    (931100, "rfi", "Remote file inclusion (URL to script)", CRITICAL, ARGS,
     r"^(https?|ftp)://[^\s]+\.(php|txt|sh|pl|asp|aspx|jsp|cgi)\??$|^(https?|ftp)://[^\s]+\?$"),

    # ---------------- Command injection ----------------
    (932100, "cmdi", "OS command chained with ; | & `", CRITICAL, A,
     r"(;|\||&|`|\$\(|\n|^)\s*(whoami|uname|ifconfig|ipconfig|wget|curl|ncat|netcat|nc\s+-|bash|zsh|powershell|cmd(\.exe)?\s|nslookup|systeminfo|net\s+(user|localgroup)|chmod|chown|mkfifo|telnet|tftp|nohup|printenv|xterm|ping\s+-[cn]\s*\d)\b"),
    (932101, "cmdi", "Unix command after shell separator", CRITICAL, A,
     r"(;|\|\|?|&&|`|\$\(|\n)\s*(cat|ls|id|pwd|echo|rm|kill|ps|env|sleep|type|dir|more|head|tail|find|ssh|scp|dig|ping|sh|python[23]?|perl|ruby|php|base64)(\s+[-/.~$\d'\"]|\s*$|\s*[;|&`)]|\s+\w+\.\w+)"),
    (932110, "cmdi", "Command substitution $( ) or backticks", CRITICAL, A, r"\$\([^)]{1,100}\)|`[^`]{1,100}`"),
    (932120, "cmdi", "Shell / interpreter path", CRITICAL, A,
     r"(/bin/(ba|z|da|k)?sh|/usr/bin/(env|perl|python|php)|cmd\.exe|powershell(\.exe)?\s+-|/dev/tcp/|\${ifs})"),
    (932130, "cmdi", "Reverse shell pattern", CRITICAL, A,
     r"(nc|ncat|netcat)\s+(-\w+\s+)*[\w.]+\s+\d{2,5}|bash\s+-i\s*>|socket\.socket\s*\(|mkfifo\s+/tmp"),

    # ---------------- SSRF ----------------
    (934100, "ssrf", "Request to internal / loopback address", CRITICAL, ARGS,
     r"^\s*(https?|gopher|dict|ftp|ldap|tftp)://(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|0x7f[0-9a-f]*|2130706433|\[?::1\]?|\[?0:0:0:0:0:ffff:7f00:1\]?|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)([:/?#]|$)"),
    (934110, "ssrf", "Cloud metadata endpoint", CRITICAL, A,
     r"169\.254\.169\.254|metadata\.google\.internal|metadata\.azure|100\.100\.100\.200|/latest/meta-data"),
    (934120, "ssrf", "Dangerous URL scheme (gopher/dict)", CRITICAL, ARGS, r"\b(gopher|dict|ldap|jar)://"),

    # ---------------- XXE ----------------
    (935100, "xxe", "XML external entity declaration", CRITICAL, ("body", "args"),
     r"<!\s*(entity|doctype)[^>]*(system|public)|<!entity\s+%"),

    # ---------------- SSTI ----------------
    (936100, "ssti", "Server-side template expression", CRITICAL, A,
     r"\{\{.{0,60}(\d+\s*[*+]\s*\d+|config|self|request|__class__|__globals__|lipsum|cycler|joiner|namespace|popen|import).{0,60}\}\}|\{%.{0,40}(import|for|if|set|include).{0,40}%\}|<%=.{1,60}%>|#\{.{1,60}\}"),
    (936110, "ssti", "Python object traversal (__class__, __mro__)", CRITICAL, A,
     r"__(class|mro|subclasses|globals|builtins|init|import)__"),
    (936120, "ssti", "Expression language injection ${...}", HIGH, A, r"\$\{\s*[\w.]+\s*[*+(]|\$\{\s*\d+\s*[*+]\s*\d+\s*\}"),

    # ---------------- Log4Shell ----------------
    (944100, "log4shell", "JNDI lookup (Log4Shell CVE-2021-44228)", CRITICAL, ("args", "body", "path", "headers", "ua"),
     r"\$\{\s*(jndi|j\$\{|\$\{lower|\$\{upper|\$\{::-j|env:|sys:|java:)"),

    # ---------------- NoSQL ----------------
    (942500, "nosqli", "MongoDB operator injection", CRITICAL, ("args", "body", "argnames"),
     r"\[\s*\$(ne|gt|gte|lt|lte|regex|where|exists|in|nin|or|and|expr)\s*\]|[\"']\s*\$(ne|gt|gte|lt|where|regex|expr)[\"']\s*:|\$where\s*:|\bthis\.\w+\s*==|sleep\s*\(\s*\d+\s*\)\s*\|\|"),

    # ---------------- CRLF ----------------
    (921100, "crlf", "CRLF injection / HTTP response splitting", CRITICAL, ("args", "path"),
     r"[\r\n]\s*(set-cookie|location|content-type|content-length|x-[\w-]+)\s*:"),

    # ---------------- Sensitive file / recon probes (path only) ----------------
    (913200, "recon", "Probe for secret / config file", CRITICAL, ("path",),
     r"/(\.env|\.git/|\.svn/|\.hg/|\.ds_store|\.htaccess|\.htpasswd|wp-config\.php|config\.php\.bak|\.aws/|id_rsa|composer\.lock|docker-compose\.ya?ml|\.npmrc|\.dockerenv)"),
    (913210, "recon", "Probe for admin panels / known vulnerable apps", MEDIUM, ("path",),
     r"/(phpmyadmin|pma|adminer|wp-admin|wp-login\.php|xmlrpc\.php|cgi-bin/|server-status|server-info|actuator/|jmx-console|manager/html|solr/|\.well-known/security\.txt\.bak)"),
    (913220, "recon", "Database / backup file probe", CRITICAL, ("path",),
     r"\.(bak|old|orig|save|swp|sql|sqlite3?|db|dump|mdb)$"),
    (913221, "recon", "Archive / config file request", MEDIUM, ("path",),
     r"\.(tar\.gz|tgz|zip|7z|rar|log|ini|conf|cfg)$"),

    # ---------------- Scanners / bots (User-Agent) ----------------
    (913100, "scanner", "Known attack tool / vulnerability scanner", CRITICAL, ("ua",),
     r"(sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|openvas|w3af|wpscan|dirbuster|gobuster|dirb|ffuf|feroxbuster|wfuzz|hydra|havij|netsparker|appscan|nuclei|jaeles|arachni|skipfish|whatweb|commix|xsser|burpcollaborator|zap/|owasp\s*zap|metasploit|morfeus|zmeu|python-requests/[0-9.]+\s*attack)"),
]

# Rules about the request itself (checked separately in engine)
PROTOCOL_RULES = {
    920100: ("protocol", "Disallowed HTTP method", HIGH),
    920110: ("protocol", "Request URL too long", MEDIUM),
    920120: ("protocol", "Request body too large", MEDIUM),
    920130: ("protocol", "Missing or empty User-Agent", LOW),
    920140: ("protocol", "Too many parameters (parameter pollution)", MEDIUM),
}

ALLOWED_METHODS = {"GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"}


class Rule:
    __slots__ = ("id", "category", "name", "severity", "targets", "pattern", "regex", "enabled", "custom")

    def __init__(self, rid, category, name, severity, targets, pattern, custom=False, enabled=True):
        self.id = rid
        self.category = category
        self.name = name
        self.severity = severity
        self.targets = tuple(targets)
        self.pattern = pattern
        self.regex = re.compile(pattern, re.I | re.S)
        self.enabled = enabled
        self.custom = custom

    def to_dict(self):
        return {
            "id": self.id, "category": self.category,
            "category_name": CATEGORIES.get(self.category, self.category),
            "name": self.name, "severity": SEVERITY_NAME.get(self.severity, "low"),
            "score": self.severity, "targets": list(self.targets),
            "pattern": self.pattern, "enabled": self.enabled, "custom": self.custom,
        }


def builtin_rules():
    return [Rule(*r) for r in _RAW_RULES]
