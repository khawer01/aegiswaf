"""
AI detector: loads the trained model and judges requests.

Model = TF-IDF on character n-grams (small pieces of text like "uni", "' or", "<scr")
        + Logistic Regression (multi-class).
It outputs:
  - prob:  how sure it is the request is an attack (0.0 - 1.0)
  - label: which attack type it thinks it is (sqli, xss, lfi, cmdi, ssrf, ssti, benign)
  - top:   the text pieces that most influenced the decision (explainable AI)
"""
import json
import os
import threading

import joblib
import numpy as np

import config
from waf.normalizer import normalize

MODEL_FILE = os.path.join(config.MODEL_DIR, "model.joblib")
METRICS_FILE = os.path.join(config.MODEL_DIR, "metrics.json")

_lock = threading.RLock()
_model = None
_meta = {}


def ml_text(path, query="", body=""):
    """Builds the exact text the AI sees for a request (same as in training)."""
    s = path or "/"
    if query:
        s += "?" + query
    if body:
        s += " " + body[:3000]
    return normalize(s)[0]


def load():
    global _model, _meta
    with _lock:
        _model = None
        if os.path.exists(MODEL_FILE):
            try:
                with open(METRICS_FILE) as f:
                    meta = json.load(f)
            except (OSError, ValueError):
                meta = {}
            import sklearn
            if meta.get("sklearn_version") != sklearn.__version__:
                return False   # saved with another scikit-learn version -> retrain
            try:
                _model = joblib.load(MODEL_FILE)
                _meta = meta
            except Exception:
                _model = None
    return _model is not None


def swap(model, meta):
    global _model, _meta
    with _lock:
        _model, _meta = model, meta


def info():
    return dict(_meta, loaded=_model is not None)


def is_ready():
    return _model is not None


def predict(text, explain=True):
    model = _model
    if model is None or not text:
        return {"prob": 0.0, "label": "benign", "top": [], "probs": {}}
    vec = model["vectorizer"]
    clf = model["classifier"]
    X = vec.transform([text])
    probs = clf.predict_proba(X)[0]
    classes = list(clf.classes_)
    bi = classes.index("benign")
    p_attack = float(1.0 - probs[bi])
    # best attack class
    attack_idx = max((i for i in range(len(classes)) if i != bi), key=lambda i: probs[i])
    label = classes[attack_idx] if p_attack >= 0.5 else "benign"
    out = {
        "prob": round(p_attack, 4),
        "label": label,
        "attack_guess": classes[attack_idx],
        "probs": {c: round(float(p), 4) for c, p in zip(classes, probs)},
        "top": [],
    }
    if explain and p_attack >= 0.3:
        # contribution of each n-gram toward "attack type" versus "benign"
        row = X.tocsr()
        idx = row.indices
        vals = row.data
        w = clf.coef_[attack_idx][idx] - clf.coef_[bi][idx]
        contrib = vals * w
        order = np.argsort(-contrib)[:8]
        names = model["feature_names"]
        out["top"] = [{"token": names[idx[j]], "weight": round(float(contrib[j]), 3)}
                      for j in order if contrib[j] > 0]
    return out
