# 🛡️ AegisWAF: AI-Powered Web Application Firewall

AegisWAF sits **in front of your website** like a security guard. Every visitor's request
passes through it first. Normal requests are forwarded to your site, and attacks are blocked
with a `403 Access Denied` page and logged to a live security dashboard.

```
 Visitor / Attacker ──► AegisWAF (port 8080) ──► Your website (e.g. port 3000)
                           │
                           └──► Dashboard: /__waf/  (logs, charts, AI, simulator)
```

Built on top of the open-source **WAFinity** project (MIT), with the detection engine,
AI model, logging, reverse proxy and dashboard rewritten and extended.

> 🔗 **Live demo:** _add your link here_ · 📄 Full explanation: [docs/PROJECT_GUIDE.md](docs/PROJECT_GUIDE.md)

## 📸 Screenshots

| Security overview | Attack simulator |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Simulator](docs/screenshots/simulator.png) |
| **Request inspector (explainable AI)** | **AI center** |
| ![Inspector](docs/screenshots/inspector.png) | ![AI Center](docs/screenshots/ai-center.png) |

---

## ✨ Features

| Layer | What it does |
|---|---|
| **Reverse proxy** | Real gatekeeper: forwards safe traffic to your site, blocks attacks |
| **Decoder** | Peels off disguises: URL / double-URL, hex, unicode, HTML entities, Base64, `CHAR()`/`fromCharCode`, SQL comment splitting, mixed case, null bytes |
| **50+ signature rules** | SQLi, NoSQLi, XSS, path traversal/LFI, RFI, command injection, SSRF, XXE, SSTI, Log4Shell, CRLF, scanners (sqlmap, nikto, nmap…), secret-file probes, protocol violations |
| **AI model** | TF-IDF character n-grams + Logistic Regression (7 classes). Runs on *every* request, catches disguised variants, explains its decision |
| **Anomaly scoring** | Each signal adds points; block when the total reaches the threshold (like OWASP CRS) |
| **Rate limiting** | Stops floods / DoS and auto-bans the IP |
| **Brute-force guard** | Limits login attempts per IP |
| **Auto-ban** | IPs that keep attacking get banned automatically |
| **Response shield** | Hides database errors and stack traces your site accidentally leaks |
| **Security headers** | Adds X-Frame-Options, nosniff, Referrer-Policy; removes `Server` |
| **Self-learning AI** | Confirmed attacks and analyst feedback become new training data, retrain from the dashboard |
| **Dashboard** | Live overview, live attack feed, logs + CSV export, request inspector with plain-English explanations, attack simulator, automated test lab, AI center, rules manager, IP control, settings. All live, no restart needed |

### Measured results (independent test set: 109 attacks + 78 tricky normal requests)

| System | Attacks detected | Normal requests wrongly blocked |
|---|---|---|
| Original WAFinity signatures | 65.1 % | 25.6 % |
| AegisWAF rules only | 90.8 % | 0 % |
| AegisWAF AI only | 90.8 % | 0 % |
| **AegisWAF (rules + AI)** | **100 %** | **0 %** |

Reproduce with `python -m tests.evaluate`, or run it live from the dashboard's **Test Lab**.

---

## 🚀 Run it on your Mac (step by step)

**1. Open Terminal**, go to the project folder (where this README is):
```bash
cd ~/Desktop/AegisWAF
```

**2. Create a private Python environment and install the libraries** (one time only):
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
> Every new Terminal window: run `cd ~/Desktop/AegisWAF` and `source venv/bin/activate` again.

**3. Start your own website** as you normally do, and note its address
(for example `http://127.0.0.1:3000` or `http://localhost:8000`).

**4. Start AegisWAF in front of it:**
```bash
python run.py --upstream http://127.0.0.1:3000
```
(replace the address with your website's). First start trains the AI (~10 s).

**5. Open in your browser:**
- **Your website, now protected:** http://127.0.0.1:8080/
- **Security dashboard:** http://127.0.0.1:8080/__waf/  (login `admin` / `admin123`)

Stop with **Ctrl + C**.

> Tip: In the dashboard, open **Settings** and set the Attack Simulator's search/login paths
> to real pages of your site.

---

## 🌍 Put it live on the internet

### Option A: Cloudflare Tunnel (fastest, free, 2 minutes)
Your Mac runs everything; Cloudflare gives you a public `https://` link.
```bash
brew install cloudflared
cloudflared tunnel --url http://localhost:8080
```
It prints a link like `https://random-words.trycloudflare.com`. Anyone can open it, and all traffic
goes through AegisWAF. Keep both Terminal windows (WAF + tunnel) open during the demo.

### Option B: Render.com (permanent link, free tier)
Use this if your website is already online somewhere.
1. Push this folder to a GitHub repository.
2. On render.com: **New + → Blueprint →** pick the repo (it reads `render.yaml`).
3. Set `UPSTREAM_URL` = your website's public address, and `WAF_ADMIN_PASSWORD`.
4. Render gives you `https://aegiswaf-xxxx.onrender.com`. That's your protected site,
   and `/__waf/` is the dashboard.

### Option C: Any Linux server / VM with Docker
```bash
docker build -t aegiswaf .
docker run -d -p 80:8080 -e UPSTREAM_URL=http://YOUR-SITE:PORT -e WAF_ADMIN_PASSWORD=StrongPass aegiswaf
```

---

## 🎓 Demo script for the evaluation (≈ 5 minutes)

1. **Overview**: explain the layers (rules, AI, rate limit, auto-ban, response shield).
2. **Attack Simulator → "Launch full attack campaign"**: watch the console turn red, toasts pop up, charts move.
3. Click a blocked line → **Request Inspector**: plain-English explanation, highlighted payload, matched rules, AI probability and the text pieces that convinced the AI.
4. Switch mode to **Off**, run SQL Injection again → attacks now reach the site. Switch back to **Block**.
5. **Test Lab → Run full test suite**: 100 % detection, 0 % false positives, comparison with the original WAFinity.
6. **AI Center**: type a disguised payload in the Playground; show self-learning and click **Retrain**.
7. **Rules Engine**: add a custom rule live; **IP Control**: show auto-banned attackers.
8. From your Ubuntu VM, attack the public link with real tools:
   ```bash
   sqlmap -u "https://YOUR-LINK/search?q=1" --batch
   nikto -h https://YOUR-LINK
   ```
   They get blocked and appear in the Live Feed.

---

## ⚙️ Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `UPSTREAM_URL` | `http://127.0.0.1:8000` | Website to protect (also editable in Settings) |
| `PORT` / `WAF_PORT` | `8080` | Port AegisWAF listens on |
| `WAF_ADMIN_USER` / `WAF_ADMIN_PASSWORD` | `admin` / `admin123` | Dashboard login (**change it when online**) |
| `WAF_SECRET_KEY` | built-in | Session cookie secret (set a random value when online) |
| `TRUST_PROXY_HEADERS` | `true` | Read the real client IP from Cloudflare / proxy headers |

## 🧰 Useful commands
```bash
python -m tests.evaluate          # benchmark: rules vs AI vs hybrid vs original WAFinity
python -m waf.ml.train            # retrain the AI model from scratch
```

## 📁 Project structure
```
run.py                 start the WAF (local)
wsgi.py                start under gunicorn (Docker / Render)
config.py              all settings + defaults
waf/engine.py          the decision pipeline (allow / block)
waf/normalizer.py      decoder that removes attacker disguises
waf/rules.py           signature rules
waf/app.py             reverse proxy + dashboard API
waf/simulator.py       attack simulator + live test lab
waf/explain.py         plain-English attack explanations
waf/storage.py         SQLite logs, IP lists, settings
waf/ml/                AI: dataset generator, training, detector, saved model
dashboard/             the web interface (HTML/CSS/JS, no external libraries)
tests/                 independent attack test set + benchmark
docs/PROJECT_GUIDE.md  simple explanation of everything (for report & viva)
```

## ⚠️ Honest limitations
- The AI is trained on generated attack/normal examples plus what it learns from your traffic,
  not on a large real-world dataset. Retrain it with `python -m waf.ml.train` after adding data.
- One process keeps rate-limit counters in memory. Fine for a single server, not a cluster.
- A WAF is an extra layer. It does not replace fixing vulnerabilities in the website itself.
