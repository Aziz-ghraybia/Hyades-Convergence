"""DeepLog (Du et al., CCS 2017) for Windows hosts: an LSTM reads the last H log keys of a host and predicts
the next one. An event whose key is not among the model's top-G predictions is anomalous.

Log key = source:event code:process name, for example
    win:4688:powershell.exe    sysmon:3:chrome.exe    win:4720:-
Keys never seen in training map to <unk>, which the model was never trained to predict, so an unseen
key is always anomalous (as in the paper).

Evaluated on BOTS v3 and NOT deployed in the pipeline: almost all of its detections come from keys never
seen in training, which a simple novelty rule matches, and it scores new benign software (Dropbox) above
the attack. Results and reasons: docs/MODELS.md, "DeepLog on real BOTS v3".

Training runs with PyTorch (train_deeplog.py); this module only needs numpy (LSTM forward pass written
out), so a deployment would not need PyTorch in the container.
"""
import json
import numpy as np

UNK = "<unk>"
PAD = "<pad>"

def log_key(doc):
    """Enriched event (soc-enriched _source) -> log key, or None for events DeepLog does not model."""
    ev = doc.get("event", {})
    ds = ev.get("dataset")
    src = {"sysmon": "sysmon", "windows_security": "win"}.get(ds)
    if not src or not ev.get("code"):
        return None
    proc = (doc.get("process", {}).get("name") or "-").lower()
    return f"{src}:{ev['code']}:{proc}"

def sigmoid(x):
    return 0.5 * (1.0 + np.tanh(0.5 * x))     # numerically stable, same values as 1/(1+e^-x)

class Model:
    """Weights exported from PyTorch nn.Embedding + nn.LSTM(batch_first) + nn.Linear."""

    def __init__(self, path):
        z = np.load(path, allow_pickle=False)
        meta = json.loads(str(z["meta"]))
        self.vocab = meta["vocab"]                       # index -> key; 0 = <pad>, 1 = <unk>
        self.index = {k: i for i, k in enumerate(self.vocab)}
        self.window, self.top_g = meta["window"], meta["top_g"]
        self.meta = meta
        self.emb = z["emb"]
        self.layers = [(z[f"w_ih{l}"], z[f"w_hh{l}"], z[f"b_ih{l}"] + z[f"b_hh{l}"]) for l in range(meta["layers"])]
        self.fc_w, self.fc_b = z["fc_w"], z["fc_b"]

    def ids(self, keys):
        u = self.index[UNK]
        return [self.index.get(k, u) for k in keys]

    def logits(self, windows):
        """windows: int array (N, window) of key ids -> (N, vocab) logits for the next key."""
        x = self.emb[windows]                                    # N, T, E
        for w_ih, w_hh, b in self.layers:
            n, t, _ = x.shape
            hdim = w_hh.shape[1]
            h = np.zeros((n, hdim), np.float32); c = np.zeros((n, hdim), np.float32)
            xi = x @ w_ih.T + b                                  # input part for all steps at once
            out = np.empty((n, t, hdim), np.float32)
            for s in range(t):
                g = xi[:, s] + h @ w_hh.T
                i, f, gg, o = np.split(g, 4, axis=1)             # PyTorch gate order
                c = sigmoid(f) * c + sigmoid(i) * np.tanh(gg)
                h = sigmoid(o) * np.tanh(c)
                out[:, s] = h
            x = out
        return x[:, -1] @ self.fc_w.T + self.fc_b

    def score(self, keys, batch=2048):
        """keys of ONE host in time order -> per event: (rank of the actual key among predictions, 1 = most
        expected; or None for the first `window` events, which have no full history)."""
        ids = np.array(self.ids(keys), np.int64)
        pad = np.full(self.window, self.index[PAD], np.int64)
        seq = np.concatenate([pad, ids])                         # first events get a padded history
        ranks = []
        for start in range(0, len(ids), batch):
            idx = np.arange(start, min(start + batch, len(ids)))
            win = np.stack([seq[i:i + self.window] for i in idx])
            lg = self.logits(win)
            lg[:, self.index[PAD]] = -np.inf
            lg[:, self.index[UNK]] = -np.inf                     # <unk> is never an expected key
            actual = ids[idx]
            ranks += list((lg > lg[np.arange(len(idx)), actual][:, None]).sum(1) + 1)
        unk = self.index[UNK]
        return [None if k == unk else int(r) for k, r in zip(ids, ranks)]   # None = unseen key

    def anomalous(self, keys):
        """-> list of (is_anomaly, rank) per event. Unseen keys are anomalous (rank None)."""
        return [(r is None or r > self.top_g, r) for r in self.score(keys)]
