# AegisWAF: Project Guide (simple explanation for report & viva)

## 1. What is a WAF?
A **Web Application Firewall** is a security guard standing in front of a website.
Every request (opening a page, submitting a form, searching) must pass the guard first.
Safe requests go through; dangerous ones are stopped and written in a logbook.

A normal network firewall checks *addresses and ports*. A WAF reads the *content* of web
requests, so it can see things like `' OR 1=1--` hidden in a search box.

## 2. How AegisWAF is built (architecture)

```
             ┌──────────────────────── AegisWAF ────────────────────────┐
 Request ──► │ 1 IP lists → 2 Rate limit → 3 Protocol checks →           │
             │ 4 Decoder → 5 Signature rules → 6 AI model →              │ ──► Your website
             │ 7 Score ≥ threshold ? BLOCK (403) : FORWARD               │ ◄── response
             │ 8 Response shield (hide DB errors) → security headers     │
             └────────────┬──────────────────────────────────────────────┘
                          ▼
                 SQLite logs ──► Dashboard (/__waf/)
```

It is a **reverse proxy**: visitors talk to AegisWAF, AegisWAF talks to the real website.

## 3. The journey of one request (step by step)
1. **IP lists**: whitelisted IPs skip checks; blacklisted / banned IPs are dropped immediately.
2. **Rate limiting**: more than 40 requests in 10 s from one IP = flood → block + temporary ban.
3. **Brute-force guard**: more than 6 login POSTs in 60 s → block.
4. **Protocol checks**: strange HTTP methods (TRACE, DEBUG), huge URLs/bodies, missing User-Agent.
5. **Decoder (normalizer)**: attackers disguise attacks. We undo every layer first:
   `%2527` → `%27` → `'`, `\x27` → `'`, `&#60;` → `<`, `UN/**/ION` → `UNION`, Base64, `CHAR(97)` → `a`.
   The disguise tricks found are recorded (they are suspicious by themselves).
6. **Signature rules**: 50+ regular-expression rules (inspired by OWASP CRS) check the decoded
   path, parameters, body, User-Agent and headers. Each rule has a severity score.
7. **AI model**: judges the whole request and gives an attack probability.
8. **Decision**: all scores are added (critical = 5, high = 4, medium = 3, low = 2, AI ≥ 85 % = 5,
   AI ≥ 60 % = 3). If total ≥ threshold (5) → **block**. This "anomaly scoring" avoids blocking
   on one weak signal (for example the word "select" in normal text only gives 4 points).
9. **After an attack**: the IP's attack counter goes up (8 attacks in 5 min = auto-ban), and if a
   critical rule fired, the request is saved as a new training example for the AI (self-learning).
10. **Response shield**: if the website's reply contains a database error or stack trace, AegisWAF
    replaces it with a generic error page so attackers learn nothing.
11. Everything is logged and appears live on the dashboard.

## 4. The AI part, in simple words
- **Data**: thousands of example requests, normal ones (shop searches, logins, comments, JSON,
  tricky text like "O'Neil", "Tom & Jerry") and attacks of 6 types (SQLi, XSS, LFI, command
  injection, SSRF, template injection), including disguised versions.
- **Features**: the text is cut into small overlapping pieces of 2–5 characters
  ("character n-grams"), e.g. `' or`, `<scr`, `../`, `union`. TF-IDF gives each piece a weight
  (common everywhere = low weight, rare and telling = high weight).
- **Model**: Logistic Regression (multi-class). It learns which pieces point to which attack.
- **Output**: probability of attack + attack type + **explanation** (the pieces that pushed it
  towards "attack"). This is *explainable AI*: the dashboard shows why it decided.
- **Why both rules and AI?** Rules are precise for known patterns; AI recognises the *shape* of
  attacks, so slightly changed or disguised payloads that no rule matches are still caught.
  Together: 100 % detection on our test set with 0 false positives.
- **Self-learning**: blocked attacks and analyst clicks ("Confirm attack" / "False positive")
  become new training data. "Retrain AI" builds a new model version (history kept).

## 5. What we improved over the original WAFinity
| Problem in WAFinity | Our fix |
|---|---|
| Only analysed text pasted into a form; did not stop real traffic | Real reverse proxy that forwards or blocks live requests |
| Rules matched `#`, `--`, `</`, `name=`, `token=`, `aws`, `internal` → 25.6 % of normal requests blocked | Rewritten context-aware rules → 0 % false positives |
| No decoding before matching, so encoded attacks slipped past rules | Multi-layer decoder (URL ×4, hex, unicode, HTML entities, Base64, charcodes, comments) |
| AI ran only if an "obfuscation" pattern matched | AI runs on every request |
| AI model was a black box: no training code, no data, 8 weak features | Full training pipeline, 68k+ n-gram features, metrics, explainability, retraining |
| Text-file log, no dashboard of logs | SQLite logs + full interactive security console |
| No rate limit, brute force, IP control, response protection | All added |
| Missing attack types | Added LFI, RFI, CMDi, XXE, SSTI, Log4Shell, NoSQLi, CRLF, scanners, recon |

## 6. Results
Independent test set (`tests/payloads.py`, not used for training): 109 attacks, 78 normal requests.

| System | Detection | False positives |
|---|---|---|
| Original WAFinity | 65.1 % | 25.6 % |
| Rules only | 90.8 % | 0 % |
| AI only | 90.8 % | 0 % |
| **AegisWAF hybrid** | **100 %** | **0 %** |

Extra stress test: 3,000 fresh normal requests → 0 blocked; 1,800 fresh attacks → 2 missed (99.9 %).
Average inspection time ≈ 1–2 ms per request.

## 7. Likely viva questions
- **What is a false positive / false negative?** FP = normal request wrongly blocked (annoys users).
  FN = attack allowed (dangerous). A good WAF keeps both low; we measure both in the Test Lab.
- **Why anomaly scoring instead of block-on-first-match?** Single weak signals (a quote, the word
  "select") appear in normal text. Adding scores means only strong or combined evidence blocks.
- **Why character n-grams?** Attacks are made of symbols and keyword fragments (`'`, `--`, `<`,
  `../`). Word-based models miss those; character pieces capture them and survive small changes.
- **Why Logistic Regression and not deep learning?** Fast (~1 ms), small, needs little data,
  and every decision can be explained. Deep models are slower and black-box.
- **Can the AI detect zero-day attacks?** Partly: it catches new *variants* and disguised forms of
  known attack families. A completely new kind of attack may need retraining. We say this honestly.
- **What is a reverse proxy?** A server that receives requests for another server, inspects them,
  and forwards them, so the real website is never contacted directly by visitors.
- **How do you stop DoS?** Per-IP sliding-window rate limiting with automatic temporary bans.
  (Very large DDoS needs network-level/CDN protection in addition.)
- **Why decode before checking?** Attackers encode payloads (`%27`, `\x27`, `&#39;`) to slip past
  simple pattern matching. Decoding first makes every disguise look the same as the original.
- **What does the response shield do?** It stops information leakage: SQL error messages reveal
  database type and query structure that attackers use to refine attacks.

## 8. Tools & technologies used
Python 3, Flask (web server), Requests (proxy forwarding), scikit-learn (AI), SQLite (logs),
HTML/CSS/JavaScript (dashboard, custom SVG charts, no external libraries), Docker / Render /
Cloudflare Tunnel (deployment), sqlmap / nikto (external attack testing).
