"""Does the LSTM add anything over "flag keys never seen in training"? Compares per-host DeepLog with that
novelty rule, per host and 10-minute bucket (what an analyst would see as alerts).

  python3 tools/models/train_deeplog.py dataset.ndjson deeplog_host.npz --group host
  python3 tools/models/deeplog_vs_novelty.py dataset.ndjson deeplog_host.npz [G]

A bucket raises an alert when it holds at least K distinct flagged keys. Validation = 12:00-13:00 (normal),
test = 09:45-12:00 (attack window; a bucket is "attack" if it contains an attack-labelled event).
"""
import collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deeplog import Model

def period(t):
    hm = t[11:16]
    return "train" if hm < "09:45" or hm >= "13:00" else "val" if hm >= "12:00" else "test"

def main(dataset, model_path, g=60):
    rows = [json.loads(l) for l in open(dataset)]
    rows.sort(key=lambda r: (r["host"], r["t"]))
    m = Model(model_path)
    by_host = collections.defaultdict(list)
    for i, r in enumerate(rows):
        by_host[r["host"]].append(i)
    rank = {}
    for idx in by_host.values():
        rank.update(zip(idx, m.score([rows[i]["key"] for i in idx])))
    test = [i for i, r in enumerate(rows) if period(r["t"]) == "test"]
    att = [i for i in test if rows[i]["label"]]
    print(f"test: {len(att)} attack events; flagged only because the key was never seen in training: "
          f"{sum(rank[i] is None for i in att)}; flagged through the LSTM ranking (G={g}): "
          f"{sum(1 for i in att if rank[i] is not None and rank[i] > g)}")
    print(f"benign test events flagged: unseen key {sum(1 for i in test if not rows[i]['label'] and rank[i] is None)}, "
          f"LSTM ranking {sum(1 for i in test if not rows[i]['label'] and rank[i] is not None and rank[i] > g)}\n")
    buckets = {(r["host"], r["t"][:15]) for r in rows}
    print(f"{'':16} {'K':>3}  {'val (normal)':>12}  {'test attack':>11}  {'test benign':>11}")
    for name, flag in (("novelty rule", lambda i: rank[i] is None),
                       (f"DeepLog G={g}", lambda i: rank[i] is None or rank[i] > g)):
        keys = collections.defaultdict(set); attack = collections.Counter()
        for i, r in enumerate(rows):
            b = (r["host"], r["t"][:15]); attack[b] += r["label"]
            if flag(i):
                keys[b].add(r["key"])
        for k in (1, 2, 3, 5, 8, 12):
            c = collections.Counter((period(b[1] + "0"), bool(attack[b]), len(keys[b]) >= k) for b in buckets)
            tot = lambda p, a: c[(p, a, True)] + c[(p, a, False)]
            print(f"{name:16} {k:>3}  {c[('val', False, True)]:>5}/{tot('val', False):<6}  "
                  f"{c[('test', True, True)]:>4}/{tot('test', True):<6}  {c[('test', False, True)]:>4}/{tot('test', False):<6}")

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 60)
