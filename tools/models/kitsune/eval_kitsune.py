"""Evaluate Kitsune RMSE scores on the full Mirai capture with per-packet behavioural labels.
  python3 tools/models/kitsune/eval_kitsune.py mirai.tsv rmse.npy [rmse_fallback.npy ...] [--json out.json]

Labels (from the packets, documented in MODELS.md):
  attack = Telnet (TCP 23/2323, either direction: infection by .107, scanning by .110)
         + ARP requests sent by the infected device after the infection starts
         + ARP replies addressed to it after the infection starts
  'after onset' variant: every packet from the first Telnet packet on is attack.
Protocol (as the authors' example.py): KitNET trains on packets 0-55,000; the threshold comes from the
RMSE of packets 55,001-100,000 (normal traffic); the test set is packets 100,000-764,137, scored once.
"""
import csv, json, sys
import numpy as np

FMG, ADG, CAL_END = 5000, 50000, 100000

def labels(tsv):
    rows = []
    with open(tsv) as f:
        r = csv.reader(f, delimiter="\t"); next(r)
        rows = [(x[2], x[7], x[6], x[12], x[13], x[15]) for x in r]   # eth.src, tcp ports, arp op/src/dst mac
    onset = next(i for i, x in enumerate(rows) if x[1] in ("23", "2323") or x[2] in ("23", "2323"))
    # the scanner: the MAC sending most ARP requests after the onset
    from collections import Counter
    scanner = Counter(x[4] for x in rows[onset:] if x[3] == "1").most_common(1)[0][0]
    y = np.zeros(len(rows), dtype=np.int8)
    for i, (src, dport, sport, op, amsrc, amdst) in enumerate(rows):
        if dport in ("23", "2323") or sport in ("23", "2323"):
            y[i] = 1
        elif i >= onset and op == "1" and amsrc == scanner:
            y[i] = 1
        elif i >= onset and op == "2" and amdst == scanner:
            y[i] = 1
    after = (np.arange(len(rows)) >= onset).astype(np.int8)
    return y, after, onset, scanner

def auc(scores, y):
    """ROC AUC by ranks (ties averaged)."""
    order = np.argsort(scores, kind="mergesort"); s = scores[order]
    ranks = np.empty(len(s)); i = 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and s[j + 1] == s[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2 + 1; i = j + 1
    pos = y.sum(); neg = len(y) - pos
    return float((ranks[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg))

def metrics(pred, y):
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0,
            "fpr": round(fp / (fp + tn), 5) if fp + tn else 0.0, "tp": tp, "fp": fp, "fn": fn, "tn": tn}

def evaluate(rmse, y, after, onset):
    cal = rmse[FMG + ADG + 1:CAL_END]
    test = slice(CAL_END, len(rmse))
    out = {"auc_behaviour": round(auc(rmse[test], y[test]), 4), "auc_after_onset": round(auc(rmse[test], after[test]), 4),
           "thresholds": {}}
    mu, sd = np.log(cal).mean(), np.log(cal).std()
    ths = {f"p{q}": float(np.percentile(cal, q)) for q in (99.0, 99.9)}
    ths["lognormal_1e-4"] = float(np.exp(mu + 3.719 * sd))      # authors' log-normal fit; one-sided p = 1e-4
    ths["max_normal"] = float(cal.max())
    pre = slice(CAL_END, onset)                                   # benign stretch before the infection
    for name, th in ths.items():
        pred = (rmse[test] >= th).astype(np.int8)
        first = next((CAL_END + i for i, v in enumerate(pred) if v and CAL_END + i >= onset), None)
        out["thresholds"][name] = {"threshold": th, "behaviour": metrics(pred, y[test]),
                                   "after_onset": metrics(pred, after[test]),
                                   "flagged_before_onset": int((rmse[pre] >= th).sum()), "packets_before_onset": onset - CAL_END,
                                   "first_alert_after_onset": first}
    return out

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    if out_json in args:
        args.remove(out_json)
    y, after, onset, scanner = labels(args[0])
    print(f"{len(y)} packets; infection onset at packet {onset}; scanner {scanner}; attack packets {int(y.sum())} "
          f"({y[CAL_END:].mean():.1%} of the test set); after-onset {int(after.sum())}")
    res = {"onset": onset, "scanner": scanner, "attack_packets": int(y.sum()), "runs": {}}
    for path in args[1:]:
        r = evaluate(np.load(path), y, after, onset); res["runs"][path] = r
        print(f"\n== {path}: ROC AUC {r['auc_behaviour']} (behaviour labels), {r['auc_after_onset']} (after onset)")
        print(f"{'threshold':16}{'P':>7}{'R':>7}{'FPR':>9}{'flagged pre-onset':>19}{'first alert':>13}")
        for n, t in r["thresholds"].items():
            b = t["behaviour"]
            print(f"{n:16}{b['precision']:>7.3f}{b['recall']:>7.3f}{b['fpr']:>9.4f}"
                  f"{t['flagged_before_onset']:>10}/{t['packets_before_onset']:<8}{str(t['first_alert_after_onset']):>13}")
    if out_json:
        json.dump(res, open(out_json, "w"), indent=2)
