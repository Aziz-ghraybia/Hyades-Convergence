"""Train DeepLog on BOTS v3 Windows hosts (Sysmon + Windows Security log keys), pick the threshold on
held-out normal data, evaluate on the attack window, export numpy weights for detection/deeplog.py.

  python3 tools/models/train_deeplog.py dataset.ndjson detection/models/deeplog.npz [--report out.json]

Needs PyTorch (training only; the pipeline does not). Time split, no attack labels used for training or
for choosing the threshold:
  train       09:00-09:45 and 13:00-16:00, benign events only
  validation  12:00-13:00, picks G (top-G predictions) for a per-event false-positive rate <= --max-fpr
  test        09:45-12:00, the attack window, scored once at the end
"""
import argparse, collections, json, os, random, sys, time
import numpy as np, torch, torch.nn as nn
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deeplog import Model, PAD, UNK

TRAIN = [("09:00", "09:45"), ("13:00", "16:00")]
VAL = [("12:00", "13:00")]
TEST = [("09:45", "12:00")]

def in_period(t, periods):
    hm = t[11:16]
    return any(a <= hm < b for a, b in periods)

class Net(nn.Module):
    def __init__(self, vocab, emb, hidden, layers):
        super().__init__()
        self.emb = nn.Embedding(vocab, emb)
        self.lstm = nn.LSTM(emb, hidden, layers, batch_first=True)
        self.fc = nn.Linear(hidden, vocab)
    def forward(self, x):
        out, _ = self.lstm(self.emb(x))
        return self.fc(out[:, -1])

GROUP = "session"            # one sequence per process (DeepLog's per-task sessions); "host" = per machine

def segments(rows, periods):
    """Per sequence, runs of consecutive events inside the periods (each run starts with a padded history)."""
    segs = []
    by_host = collections.defaultdict(list)
    for r in rows:
        by_host[r[GROUP]].append(r)
    for host, rs in by_host.items():
        cur = []
        for r in rs:
            if in_period(r["t"], periods):
                cur.append(r)
            elif cur:
                segs.append(cur); cur = []
        if cur:
            segs.append(cur)
    return segs

def windows(segs, index, w):
    pad, unk = index[PAD], index[UNK]
    X, Y = [], []
    for seg in segs:
        ids = [pad] * w + [index.get(r["key"], unk) for r in seg]
        for i in range(w, len(ids)):
            if ids[i] != unk:                       # the model is never trained to predict <unk>
                X.append(ids[i - w:i]); Y.append(ids[i])
    return torch.tensor(X), torch.tensor(Y)

def export(net, vocab, cfg, path):
    sd = {k: v.detach().numpy().astype(np.float32) for k, v in net.state_dict().items()}
    arrs = {"emb": sd["emb.weight"], "fc_w": sd["fc.weight"], "fc_b": sd["fc.bias"]}
    for l in range(cfg["layers"]):
        for a, b in (("w_ih", "weight_ih_l"), ("w_hh", "weight_hh_l"), ("b_ih", "bias_ih_l"), ("b_hh", "bias_hh_l")):
            arrs[f"{a}{l}"] = sd[f"lstm.{b}{l}"]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    np.savez_compressed(path, meta=np.array(json.dumps({**cfg, "vocab": vocab})), **arrs)

def score_hosts(model, rows):
    """Score each host's whole sequence in time order -> {row index: (anomalous, rank)}."""
    by_host = collections.defaultdict(list)
    for i, r in enumerate(rows):
        by_host[r["host"]].append(i)
    out = {}
    for host, idx in by_host.items():
        for i, res in zip(idx, model.anomalous([rows[i]["key"] for i in idx])):
            out[i] = res
    return out

def metrics(rows, idx, flags):
    tp = sum(1 for i in idx if rows[i]["label"] and flags[i]); fn = sum(1 for i in idx if rows[i]["label"] and not flags[i])
    fp = sum(1 for i in idx if not rows[i]["label"] and flags[i]); tn = sum(1 for i in idx if not rows[i]["label"] and not flags[i])
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 3), "recall": round(r, 3),
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset"); ap.add_argument("out"); ap.add_argument("--report")
    ap.add_argument("--window", type=int, default=10); ap.add_argument("--emb", type=int, default=32)
    ap.add_argument("--hidden", type=int, default=64); ap.add_argument("--layers", type=int, default=2)
    ap.add_argument("--epochs", type=int, default=15); ap.add_argument("--min-count", type=int, default=2)
    ap.add_argument("--max-fpr", type=float, default=0.01); ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--group", choices=["session", "host"], default="session")
    a = ap.parse_args()
    random.seed(a.seed); np.random.seed(a.seed); torch.manual_seed(a.seed); torch.set_num_threads(2)

    rows = [json.loads(l) for l in open(a.dataset)]
    global GROUP
    GROUP = a.group
    rows.sort(key=lambda r: (r[GROUP], r["t"]))           # stable: keeps file order within the same second
    train_rows = [r for r in rows if in_period(r["t"], TRAIN) and not r["label"]]
    counts = collections.Counter(r["key"] for r in train_rows)
    vocab = [PAD, UNK] + sorted(k for k, c in counts.items() if c >= a.min_count)
    index = {k: i for i, k in enumerate(vocab)}
    X, Y = windows(segments(train_rows, TRAIN), index, a.window)
    print(f"train: {len(train_rows)} benign events, {len(vocab)} keys, {len(X)} windows")

    net = Net(len(vocab), a.emb, a.hidden, a.layers)
    opt = torch.optim.Adam(net.parameters(), lr=2e-3); lossf = nn.CrossEntropyLoss()
    t0 = time.time()
    for ep in range(a.epochs):
        perm = torch.randperm(len(X)); tot = 0.0
        for s in range(0, len(X), 256):
            b = perm[s:s + 256]
            opt.zero_grad(); loss = lossf(net(X[b]), Y[b]); loss.backward(); opt.step()
            tot += loss.item() * len(b)
        print(f"  epoch {ep + 1:2}  loss {tot / len(X):.4f}  ({time.time() - t0:.0f} s)")
    cfg = {"group": GROUP, "window": a.window, "emb": a.emb, "hidden": a.hidden, "layers": a.layers, "top_g": 0,
           "trained_on": "BOTS v3 2018-08-20 " + ", ".join(f"{x}-{y}" for x, y in TRAIN) + " UTC, benign only",
           "train_events": len(train_rows)}
    export(net, vocab, cfg, a.out)

    # Inference with the exported numpy model (what the pipeline runs), ranks for every event
    model = Model(a.out)
    ranks = {}
    by_host = collections.defaultdict(list)
    for i, r in enumerate(rows):
        by_host[r[GROUP]].append(i)
    for host, idx in by_host.items():
        for i, rk in zip(idx, model.score([rows[i]["key"] for i in idx])):
            ranks[i] = rk
    # same predictions as PyTorch? (checks the numpy LSTM)
    with torch.no_grad():
        xs, _ = windows(segments(train_rows[:400], TRAIN), index, a.window)
        assert np.allclose(net(xs[:64]).numpy(), model.logits(xs[:64].numpy()), atol=1e-4), "numpy LSTM differs"

    val = [i for i, r in enumerate(rows) if in_period(r["t"], VAL) and not r["label"]]
    test = [i for i, r in enumerate(rows) if in_period(r["t"], TEST)]
    flag = lambda i, g: ranks[i] is None or ranks[i] > g
    def sessions(idx, g):
        """-> (label, flagged) per sequence: attack if any attack event, flagged if any anomalous event."""
        agg = {}
        for i in idx:
            k = rows[i][GROUP]; l, f = agg.get(k, (0, False))
            agg[k] = (l or rows[i]["label"], f or flag(i, g))
        return list(agg.values())
    choice = None; table = []
    for g in (1, 2, 3, 5, 7, 9, 12, 15, 20, 30):
        vs = sessions(val, g)
        vfpr = sum(f for _, f in vs) / len(vs)               # share of normal sequences with an anomaly
        m = metrics(rows, test, {i: flag(i, g) for i in test})
        ts_ = sessions(test, g)
        stp = sum(1 for l, f in ts_ if l and f); sfn = sum(1 for l, f in ts_ if l and not f)
        sfp = sum(1 for l, f in ts_ if not l and f); stn = sum(1 for l, f in ts_ if not l and not f)
        m |= {"seq_tp": stp, "seq_fn": sfn, "seq_fp": sfp, "seq_tn": stn,
              "seq_recall": round(stp / (stp + sfn), 3) if stp + sfn else 0.0,
              "seq_fpr": round(sfp / (sfp + stn), 4) if sfp + stn else 0.0}
        table.append({"g": g, "val_fpr": round(vfpr, 4), **m})
        if choice is None and vfpr <= a.max_fpr:
            choice = g
    choice = choice or 30
    cfg["top_g"] = choice
    export(net, vocab, cfg, a.out)                         # final file carries the chosen G

    print(f"\nvalidation (12:00-13:00, {len(val)} benign events) picks G = {choice} (share of normal {GROUP}s flagged <= {a.max_fpr})")
    print(f"test 09:45-12:00: {len(test)} events, {sum(rows[i]['label'] for i in test)} attack")
    print(f"{'':12}{'--------- events ---------':>34}   ------- {GROUP}s -------")
    print(f"{'G':>3} {'val FPR':>8} {'P':>7} {'R':>6} {'FPR':>7} {'TP':>5} {'FP':>5}   {'R':>5} {'FPR':>7} {'TP':>4} {'FP':>5}")
    for t in table:
        mark = "  <- chosen" if t["g"] == choice else ""
        print(f"{t['g']:>3} {t['val_fpr']:>8.4f} {t['precision']:>7.3f} {t['recall']:>6.3f} {t['fpr']:>7.4f} {t['tp']:>5} {t['fp']:>5}"
              f"   {t['seq_recall']:>5.3f} {t['seq_fpr']:>7.4f} {t['seq_tp']:>4} {t['seq_fp']:>5}{mark}")
    if a.report:
        json.dump({"config": cfg | {"vocab_size": len(vocab)}, "table": table,
                   "ranks": {str(i): ranks[i] for i in test}}, open(a.report, "w"))

if __name__ == "__main__":
    main()
