"""Entry point for production servers (gunicorn), used by Docker / Render.
    gunicorn -w 1 --threads 16 -b 0.0.0.0:$PORT wsgi:app
(keep 1 worker: rate-limit counters live in memory)
"""
from waf.app import app, startup

startup()
