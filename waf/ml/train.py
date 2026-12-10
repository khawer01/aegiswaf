"""
Trains the AI model.

Run from the project folder:   python -m waf.ml.train
The dashboard's "Retrain AI" button calls train() too, and adds the
samples the WAF has learned from real traffic (self-learning).
"""
import json
import os
import sys
import time

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import config  # noqa: E402
from waf.ml import dataset  # noqa: E402
from waf.ml.detector import METRICS_FILE, MODEL_FILE  # noqa: E402
from waf.normalizer import normalize  # noqa: E402


def train(learned=None, seed=42, progress=None):
    """learned: list of (text, label) already-normalized samples captured from live traffic."""
    t0 = time.time()
    say = progress or (lambda m: print(m, flush=True))
    say("Generating training data ...")
    raw = dataset.generate(seed=seed)
    texts = [normalize(t)[0] for t, _ in raw]
    labels = [lab for _, lab in raw]
    base_n = len(texts)

    learned = learned or []
    learned_n = 0
    for text, lab in learned:
        if lab in dataset.LABELS and text:
            # learned real-world samples count 3x
            texts += [text] * 3
            labels += [lab] * 3
            learned_n += 1

    X_tr, X_te, y_tr, y_te = train_test_split(texts, labels, test_size=0.2, random_state=seed, stratify=labels)

    say(f"Training on {len(X_tr)} samples ({learned_n} learned from live traffic) ...")
    vec = TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2, max_features=80000,
                          sublinear_tf=True, lowercase=True)
    Xtr = vec.fit_transform(X_tr)
    clf = LogisticRegression(C=6.0, max_iter=3000, class_weight="balanced")
    clf.fit(Xtr, y_tr)

    say("Evaluating ...")
    pred = clf.predict(vec.transform(X_te))
    y_bin = np.array([y != "benign" for y in y_te])
    p_bin = np.array([p != "benign" for p in pred])
    classes = list(clf.classes_)
    cm = confusion_matrix(y_te, pred, labels=classes).tolist()
    tn = int(((~y_bin) & (~p_bin)).sum()); fp = int(((~y_bin) & p_bin).sum())
    fn = int((y_bin & ~p_bin).sum()); tp = int((y_bin & p_bin).sum())

    metrics = {
        "version": time.strftime("v%Y%m%d-%H%M%S"),
        "trained_at": time.time(),
        "algorithm": "TF-IDF character n-grams (2-5) + Logistic Regression (multi-class)",
        "classes": classes,
        "train_samples": len(X_tr), "test_samples": len(X_te),
        "base_samples": base_n, "learned_samples": learned_n,
        "features": len(vec.get_feature_names_out()),
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "precision": round(precision_score(y_bin, p_bin), 4),
        "recall": round(recall_score(y_bin, p_bin), 4),
        "f1": round(f1_score(y_bin, p_bin), 4),
        "macro_f1": round(f1_score(y_te, pred, average="macro"), 4),
        "false_positive_rate": round(fp / max(1, fp + tn), 4),
        "binary_confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "confusion_matrix": cm,
        "train_seconds": 0,
        "sklearn_version": __import__("sklearn").__version__,
    }
    model = {"vectorizer": vec, "classifier": clf, "feature_names": vec.get_feature_names_out()}
    metrics["train_seconds"] = round(time.time() - t0, 1)

    os.makedirs(config.MODEL_DIR, exist_ok=True)
    tmp = MODEL_FILE + ".tmp"
    joblib.dump(model, tmp, compress=3)
    os.replace(tmp, MODEL_FILE)
    with open(METRICS_FILE, "w") as f:
        json.dump(metrics, f, indent=2)
    say(f"Done. accuracy={metrics['accuracy']} precision={metrics['precision']} "
        f"recall={metrics['recall']} FPR={metrics['false_positive_rate']} in {metrics['train_seconds']}s")
    return model, metrics


if __name__ == "__main__":
    train()
