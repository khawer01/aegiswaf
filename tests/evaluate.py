"""
Offline evaluation: runs every test payload through the WAF engine directly
and prints detection rate + false positives for:
   1) Signature rules only   2) AI only   3) Hybrid (rules + AI) = AegisWAF
   4) Original WAFinity signature checker (for comparison)

Usage:  python -m tests.evaluate          (add --verbose to list misses)
Writes results to data/evaluation.json (shown in the dashboard Test Lab).
"""
import json
import os
import sys
import tempfile
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402

_real_data_dir = config.DATA_DIR
config.DATA_DIR = tempfile.mkdtemp()
config.DB_PATH = os.path.join(config.DATA_DIR, "eval.db")

from tests.payloads import ATTACKS, BENIGN  # noqa: E402
from waf import storage  # noqa: E402
from waf.engine import Engine, RequestInfo  # noqa: E402
from waf.ml import detector  # noqa: E402



def build(item):
    cat, method, path, query, body, ctype, ua = item
    headers = {"User-Agent": ua, "Host": "shop.local"} if ua else {"Host": "shop.local"}
    if ctype:
        headers["Content-Type"] = ctype
    return RequestInfo(method, path, query, headers, body.encode(), "203.0.113.10")


def make_engine(**over):
    e = Engine()
    s = dict(e.settings)
    s.update(rate_limit_enabled=False, autoban_enabled=False, auto_learn=False, bruteforce_enabled=False)
    s.update(over)
    e.settings = s
    return e


def original_checker():
    try:
        from tests.baseline.wafinity_signature_checker import check_signature
        return check_signature
    except Exception:
        return None


def run(verbose=False):
    storage.init()
    detector.load()
    hybrid = make_engine()
    rules_only = make_engine(ml_enabled=False)
    orig = original_checker()
    ml_conf = hybrid.settings["ml_block_confidence"]

    systems = ["rules", "ai", "hybrid"] + (["original"] if orig else [])
    det = {s: defaultdict(lambda: [0, 0]) for s in systems}   # cat -> [detected, total]
    fp = {s: 0 for s in systems}
    misses, fps = [], []

    def judge(item):
        req = build(item)
        res = {}
        h = hybrid.inspect(req, record=False, learn=False)
        res["hybrid"] = h["action"] == "blocked"
        res["rules"] = rules_only.inspect(req, record=False, learn=False)["action"] == "blocked"
        res["ai"] = bool(h["ml"] and h["ml"]["prob"] >= ml_conf)
        if orig:
            raw = f"{item[1]} {item[2]}{'?' + item[3] if item[3] else ''} {item[4]} User-Agent: {item[6]}"
            res["original"] = orig(raw) != "valid"
        return res, h

    for item in ATTACKS:
        res, h = judge(item)
        for s in systems:
            det[s][item[0]][1] += 1
            det[s][item[0]][0] += int(res[s])
        if not res["hybrid"]:
            misses.append((item, h["score"], h["ml"]["prob"] if h["ml"] else None))
    for item in BENIGN:
        res, h = judge(item)
        for s in systems:
            fp[s] += int(res[s])
        if res["hybrid"]:
            fps.append((item, h["reason"]))

    total_att = len(ATTACKS)
    summary = {}
    for s in systems:
        d = sum(v[0] for v in det[s].values())
        summary[s] = {
            "detected": d, "attacks": total_att, "detection_rate": round(100 * d / total_att, 1),
            "false_positives": fp[s], "benign": len(BENIGN),
            "false_positive_rate": round(100 * fp[s] / len(BENIGN), 1),
            "by_category": {c: {"detected": v[0], "total": v[1]} for c, v in sorted(det[s].items())},
        }

    names = {"rules": "Signature rules only", "ai": "AI model only", "hybrid": "AegisWAF (rules + AI)",
             "original": "Original WAFinity signatures"}
    print("\n=== AegisWAF evaluation on independent test set ===")
    print(f"{len(ATTACKS)} attacks, {len(BENIGN)} normal requests\n")
    print(f"{'System':32s} {'Detection':>10s} {'False pos.':>11s}")
    for s in systems:
        r = summary[s]
        print(f"{names[s]:32s} {r['detection_rate']:>9.1f}% {r['false_positive_rate']:>10.1f}%")
    print("\nHybrid detection by category:")
    for c, v in summary["hybrid"]["by_category"].items():
        print(f"  {c:10s} {v['detected']}/{v['total']}")
    if verbose or misses:
        print("\nMissed attacks:")
        for it, sc, p in misses:
            print(f"  [{it[0]}] {it[2]}?{it[3]} {it[4][:60]} ua={it[6][:30]!r} score={sc} ai={p}")
    if verbose or fps:
        print("\nFalse positives:")
        for it, why in fps:
            print(f"  {it[2]}?{it[3]} {it[4][:80]}  -> {why}")

    out = {"summary": summary, "names": names, "attacks": len(ATTACKS), "benign": len(BENIGN)}
    os.makedirs(_real_data_dir, exist_ok=True)
    with open(os.path.join(_real_data_dir, "evaluation.json"), "w") as f:
        json.dump(out, f, indent=2)
    return out


if __name__ == "__main__":
    run("--verbose" in sys.argv)
