"""
AegisWAF - central configuration.
Every value can be overridden with an environment variable of the same name.
Most of these can also be changed live from the dashboard (Settings page).
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _env(name, default, cast=str):
    val = os.environ.get(name)
    if val is None:
        return default
    if cast is bool:
        return val.lower() in ("1", "true", "yes", "on")
    return cast(val)


# --- Network -------------------------------------------------------------
# Port the WAF listens on (this is the port visitors use)
WAF_HOST = _env("WAF_HOST", "0.0.0.0")
WAF_PORT = _env("PORT", _env("WAF_PORT", 8080, int), int)

# The real website that the WAF protects (the "upstream" / "backend")
UPSTREAM_URL = _env("UPSTREAM_URL", "http://127.0.0.1:8000")  # YOUR website address

# Trust X-Forwarded-For (needed behind Render/Cloudflare and for the attack simulator)
TRUST_PROXY_HEADERS = _env("TRUST_PROXY_HEADERS", True, bool)

# --- Dashboard -------------------------------------------------------------
ADMIN_PREFIX = "/__waf"
ADMIN_USERNAME = _env("WAF_ADMIN_USER", "admin")
ADMIN_PASSWORD = _env("WAF_ADMIN_PASSWORD", "admin123")
SECRET_KEY = _env("WAF_SECRET_KEY", "change-me-aegis-waf-secret")

# --- Storage ---------------------------------------------------------------
DATA_DIR = _env("WAF_DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.path.join(DATA_DIR, "aegis.db")
MODEL_DIR = os.path.join(BASE_DIR, "waf", "ml", "models")

# --- Default detection settings (live-editable in dashboard) ---------------
DEFAULT_SETTINGS = {
    # block = stop attacks | monitor = only log them | off = WAF disabled
    "mode": "block",
    # address of the protected website (can be changed live in Settings)
    "upstream_url": UPSTREAM_URL,
    # pages of your site the Attack Simulator aims at
    "sim_search_path": "/search",
    "sim_search_param": "q",
    "sim_login_path": "/login",
    # total anomaly score needed to block a request (critical rule = 5)
    "block_threshold": 5,
    # AI model
    "ml_enabled": True,
    "ml_block_confidence": 0.85,   # AI alone blocks above this probability
    "ml_suspect_confidence": 0.60,  # AI adds a warning score above this
    # Rate limiting / DoS protection
    "rate_limit_enabled": True,
    "rate_limit_requests": 40,      # max requests ...
    "rate_limit_window": 10,        # ... per this many seconds
    "rate_limit_ban_seconds": 60,
    # Brute force protection on login pages
    "bruteforce_enabled": True,
    "bruteforce_paths": "/login,/admin/login,/wp-login.php",
    "bruteforce_attempts": 6,
    "bruteforce_window": 60,
    # Auto-ban repeat attackers
    "autoban_enabled": True,
    "autoban_attacks": 8,           # attacks ...
    "autoban_window": 300,          # ... within this many seconds
    "autoban_seconds": 600,
    # Response protection
    "response_inspection": True,    # hide database errors / stack traces
    "security_headers": True,       # add protective HTTP headers
    # Size limits
    "max_body_kb": 512,
    "max_url_length": 2048,
    # AI self-learning: feed confirmed attacks back into training data
    "auto_learn": True,
}
