"""DomURLs: does a domain a client looked up look malicious?

The model is DomURLs_BERT (amahdaouy/DomURLs_BERT), a BERT encoder pre-trained on domain names and URLs.
It is published as an encoder only, with no malicious/benign output, so a small head is trained on top of
it: the encoder turns each domain into a vector (mean of its token vectors), and a logistic regression
learns which vectors belong to malicious domains. The encoder is frozen: training the head takes minutes
on a CPU and little memory, where fine-tuning all of BERT would not fit next to the rest of the stack.

Input: DNS lookups in soc-enriched (event.dataset 'dns'), grouped by client IP and registrable domain
('ws014.coinhive.com' -> 'coinhive.com'). Each distinct domain is scored once. Not scored:
  internal names  no public suffix, the organisation's own domains (ORG_DOMAINS), reverse lookups
  known domains   the 100k most visited sites (Chrome UX Report) and advertising / analytics services
                  (Disconnect list), in known_domains.txt.gz: an alert on them would be noise

  python domurls_job.py --train       # embed the labelled list, fit the head, print held-out metrics, save it
  python domurls_job.py --dry-run     # score and print the top domains and the alerts, write nothing
  python domurls_job.py               # score and write alerts to 'alerts'
  python domurls_job.py --top 40      # also print the 40 highest-scored domains (alerted or not)
  python domurls_job.py --train --baseline; python domurls_job.py --baseline
                                      # the same with a character n-gram model, for comparison (never writes alerts)

The model is downloaded from Hugging Face on first use and kept in the HF cache volume. The head and the
scores of domains already seen are kept in the state folder (/app/state = ./data/domurls).
"""
import argparse, collections, csv, datetime as dt, gzip, json, os, sys, time
import numpy as np
from alert_schema import make_alert, TEMPLATE

OS_URL = os.environ.get("OPENSEARCH_URL", "http://localhost:9200")
SRC, DST = os.environ.get("SOURCE_INDEX", "soc-enriched"), "alerts"
MODEL_ID = os.environ.get("DOMURLS_MODEL", "amahdaouy/DomURLs_BERT")
STATE = os.environ.get("DOMURLS_STATE", "/app/state")
HERE = os.path.dirname(os.path.abspath(__file__))
TRAIN_CSV = os.environ.get("DOMURLS_TRAIN", os.path.join(HERE, "domurls", "train_domains.csv"))
KNOWN = os.environ.get("DOMURLS_KNOWN", os.path.join(HERE, "domurls", "known_domains.txt.gz"))
ORG_DOMAINS = {d.strip().lower() for d in os.environ.get("ORG_DOMAINS", "froth.ly").split(",") if d.strip()}
MAX_FPR = 0.01          # the alert threshold is the lowest score that keeps held-out false positives <= 1%
GRID = [round(x, 2) for x in np.arange(0.50, 0.991, 0.01)]

# ------------------------------------------------------------------ encoder
class BertEncoder:
    """Domain names -> vectors with DomURLs_BERT (mean of the last layer over real tokens)."""
    def __init__(self, model_id=None, batch=None, max_len=64):
        import torch
        from transformers import AutoModel, AutoTokenizer
        model_id = model_id or MODEL_ID
        batch = batch or int(os.environ.get("DOMURLS_BATCH", "32"))
        self.torch, self.batch, self.max_len, self.name = torch, batch, max_len, model_id
        self.tok = AutoTokenizer.from_pretrained(model_id)
        self.model = AutoModel.from_pretrained(model_id).eval()

    def __call__(self, texts):
        out = []
        with self.torch.inference_mode():
            for i in range(0, len(texts), self.batch):
                b = self.tok(list(texts[i:i + self.batch]), padding=True, truncation=True,
                             max_length=self.max_len, return_tensors="pt")
                h = self.model(**b).last_hidden_state
                m = b["attention_mask"].unsqueeze(-1).to(h.dtype)
                out.append(((h * m).sum(1) / m.sum(1).clamp(min=1)).float().numpy())
        return np.vstack(out) if out else np.zeros((0, 1))

class NgramEncoder:
    """Baseline for comparison (--baseline): character 2-5-gram TF-IDF (2,048 most frequent n-grams),
    fitted on the labelled list itself, so it is rebuilt identically wherever it runs. No download."""
    name = "char-ngram-baseline"
    def __init__(self, fit_on=None):
        from sklearn.feature_extraction.text import TfidfVectorizer
        fit_on = fit_on if fit_on is not None else load_labelled()[0]
        self.v = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True,
                                 max_features=2048, dtype=np.float32).fit(fit_on)
    def __call__(self, texts):
        return self.v.transform(list(texts)).toarray()

def make_encoder(name):
    return NgramEncoder() if name == NgramEncoder.name else BertEncoder(name)

# ------------------------------------------------------------------ head
def _sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -50, 50)))

def head_scores(head, X):
    X = (np.asarray(X, dtype=np.float64) - np.array(head["mean"])) / np.array(head["scale"])
    return _sigmoid(X @ np.array(head["coef"]) + head["intercept"])

def _row(y, p, t):
    f, neg, pos = p >= t, int((y == 0).sum()), int((y == 1).sum())
    tp, fp = int((f & (y == 1)).sum()), int((f & (y == 0)).sum())
    return {"precision": round(tp / max(1, int(f.sum())), 4), "recall": round(tp / max(1, pos), 4),
            "fpr": round(fp / max(1, neg), 4), "tp": tp, "fp": fp, "fn": pos - tp, "tn": neg - fp}

def _metrics(y, p):
    from sklearn.metrics import roc_auc_score
    return {"auc": round(float(roc_auc_score(y, p)), 4), "test_size": int(len(y)), "malicious": int((y == 1).sum()),
            "benign": int((y == 0).sum()), "by_threshold": {f"{t:.2f}": _row(y, p, t) for t in GRID}}

def pick_threshold(p, y, max_fpr=MAX_FPR):
    """Lowest threshold that lets at most max_fpr of the held-out benign domains through: just above the
    (k+1)-th highest benign score, k = allowed false positives. Exact, not limited to a grid."""
    neg = np.sort(np.asarray(p)[np.asarray(y) == 0])
    k = int(np.floor(max_fpr * len(neg)))
    if len(neg) <= k:
        return 0.5
    return float(np.nextafter(neg[-(k + 1)], np.inf))

def fit_head(X, y, C=1.0):
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    sc = StandardScaler().fit(X)
    lr = LogisticRegression(C=C, max_iter=3000, class_weight="balanced").fit(sc.transform(X), y)
    return {"mean": sc.mean_.tolist(), "scale": [float(s) if s > 0 else 1.0 for s in sc.scale_],
            "coef": lr.coef_[0].tolist(), "intercept": float(lr.intercept_[0])}

def load_labelled(path=TRAIN_CSV):
    with open(path) as f:
        rows = [r for r in csv.DictReader(f) if r.get("domain")]
    return [r["domain"].strip().lower() for r in rows], np.array([int(r["label"]) for r in rows])

def train(encoder, domains, y, seed=42, log=print):
    """80/20 split: held-out metrics and the threshold come from the 20%; the saved head is then refit on
    all labelled domains with the same settings."""
    from sklearn.model_selection import train_test_split
    t0 = time.time()
    X = encoder(domains)
    log(f"embedded {len(domains)} domains in {time.time() - t0:.0f}s ({X.shape[1]} dimensions)")
    idx = np.arange(len(domains))
    tr, te = train_test_split(idx, test_size=0.2, random_state=seed, stratify=y)
    h = fit_head(X[tr], y[tr])
    p = head_scores(h, X[te])
    m = _metrics(y[te], p)
    thr = pick_threshold(p, y[te])
    m["chosen"] = _row(y[te], p, thr)
    head = {**fit_head(X, y), "model": getattr(encoder, "name", "encoder"), "pooling": "mean",
            "dim": int(X.shape[1]), "threshold": thr, "max_fpr": MAX_FPR, "metrics": m,
            "train_size": int(len(y)), "trained": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
    return head

def save_json(path, obj):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)

# ------------------------------------------------------------------ scoring DNS
def load_known(path=KNOWN):
    if not os.path.exists(path):
        return set()
    with gzip.open(path, "rt") as f:
        return {l.strip() for l in f if l.strip()}

def skip_reason(domain, known):
    if not domain:
        return "internal"
    if domain in ORG_DOMAINS or any(domain.endswith("." + o) for o in ORG_DOMAINS):
        return "internal"
    if domain in known:
        return "known"
    return None

def group_lookups(docs):
    """[(event_id, doc)] DNS events -> {(client ip, registrable domain): [(event_id, doc)] in time order}."""
    groups = collections.defaultdict(list)
    for eid, d in docs:
        dom = d.get("dns", {}).get("question", {}).get("registered_domain") or ""
        ip = d.get("source", {}).get("ip") or ""
        groups[(ip, dom)].append((eid, d))
    for g in groups.values():
        g.sort(key=lambda x: x[1].get("@timestamp") or "")
    return groups

def lookup_line(d):
    q = d.get("dns", {})
    ans = ", ".join(q.get("resolved_ip", [])[:3])
    return (f"{(d.get('@timestamp') or '')[:19]} {d.get('source', {}).get('ip', '?')} asked "
            f"{q.get('question', {}).get('type', '?')} {q.get('question', {}).get('name', '?')} -> "
            f"{q.get('response_code', '?')}{' ' + ans if ans else ''}")

def alert_for(ip, dom, events, p, head):
    docs = [d for _, d in events]
    names = sorted({d["dns"]["question"]["name"] for d in docs if d.get("dns", {}).get("question", {}).get("name")})
    ioc = sorted({m["indicator"] for d in docs for m in d.get("threat", {}).get("matches", [])})
    resolved = sorted({ip_ for d in docs for ip_ in d.get("dns", {}).get("resolved_ip", [])})
    host = next((d.get("host", {}).get("name") for d in docs if d.get("host", {}).get("name")), None)
    return make_alert(
        "model:domurls",
        {"id": "model-domurls", "name": "domurls",
         "title": f"Lookup of a suspicious-looking domain: {dom} (DomURLs {p:.2f})",
         "level": "high" if ioc else "medium",      # the name alone is a lead, an IOC match corroborates it
         "technique": ["T1071.004"], "tactic": ["command-and-control"],
         "description": ("DomURLs_BERT judged the domain name alone to resemble known malicious domains "
                         "(phishing, malware). It does not see the site: confirm with threat intel before blocking.")},
        events, {"source_ip": ip, "host": host},
        ioc=ioc, observables=[dom] + names[:20] + resolved[:20],
        scores={"domurls": round(float(p), 4)},
        extra={"domain": dom, "names": names[:10], "lookups": len(events), "resolved_ip": resolved[:10],
               "threshold": head["threshold"], "model": head.get("model")},
        sample=[lookup_line(d) for d in docs[:3]])

def score_domains(domains, encoder, head, cache):
    """Score the domains not in the cache (one model pass), update the cache, return {domain: score}."""
    todo = sorted(d for d in domains if d not in cache)
    if todo:
        for d, p in zip(todo, head_scores(head, encoder(todo))):
            cache[d] = round(float(p), 4)
    return {d: cache[d] for d in domains}

def run(docs, encoder, head, known=None, cache=None, threshold=None):
    """docs: [(event_id, soc-enriched doc)] of DNS lookups -> (alerts, report)."""
    known = load_known() if known is None else known
    cache = {} if cache is None else cache
    thr = head["threshold"] if threshold is None else threshold
    groups = group_lookups(docs)
    reasons = collections.Counter()
    domains = set()
    for dom in {d for _, d in groups}:
        r = skip_reason(dom, known)
        reasons[r or "scored"] += 1
        if not r:
            domains.add(dom)
    scores = score_domains(domains, encoder, head, cache)
    alerts = [alert_for(ip, dom, ev, scores[dom], {**head, "threshold": thr})
              for (ip, dom), ev in sorted(groups.items()) if dom in scores and scores[dom] >= thr and ip]
    alerts.sort(key=lambda a: a["window"]["start"])
    report = {"lookups": len(docs), "domains": dict(reasons), "threshold": thr,
              "above_threshold": sorted((d for d in scores if scores[d] >= thr), key=lambda d: -scores[d]),
              "scores": scores}
    return alerts, report

def fetch_dns(es):
    from opensearchpy.helpers import scan
    q = {"query": {"term": {"event.dataset": "dns"}},
         "_source": ["@timestamp", "event.original", "event.id", "source.ip", "host.name", "dns", "asset",
                     "threat.matches"]}
    return [(h["_id"], h["_source"]) for h in scan(es, index=SRC, query=q, size=2000)]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", action="store_true", help="train the head on the labelled list and save it")
    ap.add_argument("--dry-run", action="store_true", help="score and print, write nothing")
    ap.add_argument("--top", type=int, default=15, help="print this many highest-scored domains")
    ap.add_argument("--threshold", type=float, help="override the threshold chosen at training")
    ap.add_argument("--baseline", action="store_true",
                    help="use the character n-gram baseline instead of DomURLs_BERT (for comparison; own head file)")
    a = ap.parse_args()
    tag = "_baseline" if a.baseline else ""
    head_path = os.path.join(STATE, f"domurls_head{tag}.json")
    cache_path = os.path.join(STATE, f"domurls_scores{tag}.json")

    if a.train:
        domains, y = load_labelled()
        name = NgramEncoder.name if a.baseline else MODEL_ID
        print(f"labelled domains: {len(y)} ({int(y.sum())} malicious, {int((y == 0).sum())} benign); "
              f"loading {name} ...", flush=True)
        head = train(NgramEncoder(domains) if a.baseline else BertEncoder(), domains, y, log=lambda s: print(s, flush=True))
        m, t = head["metrics"], head["threshold"]
        print(f"held-out ({m['test_size']} domains: {m['malicious']} malicious, {m['benign']} benign): AUC {m['auc']}")
        for k, r in [(k, m["by_threshold"][k]) for k in ("0.50", "0.70", "0.90")] + [(f"{t:.4f}", m["chosen"])]:
            print(f"  threshold {k}: precision {r['precision']:.3f}  recall {r['recall']:.3f}  "
                  f"false positive rate {r['fpr']:.3f}")
        print(f"chosen threshold {t:.4f} (lowest with false positive rate <= {MAX_FPR:.0%}): "
              f"catches {m['chosen']['recall']:.0%} of malicious domains at {m['chosen']['precision']:.0%} precision")
        save_json(head_path, head)
        if os.path.exists(cache_path):
            os.remove(cache_path)             # scores of the old head no longer apply
        print(f"head saved: {head_path}")
        return

    if not os.path.exists(head_path):
        raise SystemExit(f"no trained head at {head_path}: run once with --train{' --baseline' if a.baseline else ''}")
    with open(head_path) as f:
        head = json.load(f)
    cache = {}
    if os.path.exists(cache_path):
        with open(cache_path) as f:
            c = json.load(f)
        cache = c.get("scores", {}) if c.get("trained") == head["trained"] else {}
    from opensearchpy import OpenSearch
    from opensearchpy.helpers import bulk
    es = OpenSearch(hosts=[OS_URL])
    docs = fetch_dns(es)
    if not docs:
        raise SystemExit(f"no DNS lookups in {SRC} (event.dataset:dns): replay the dns role first (RUNBOOK 19)")
    print(f"{len(docs)} DNS lookups; {len(cache)} domain scores cached; loading {head['model']} ...", flush=True)
    t0 = time.time()
    alerts, rep = run(docs, make_encoder(head["model"]), head, cache=cache, threshold=a.threshold)
    save_json(cache_path, {"trained": head["trained"], "scores": cache})
    d = rep["domains"]
    print(f"distinct domains: {d.get('scored', 0)} scored, {d.get('known', 0)} known/popular, "
          f"{d.get('internal', 0)} internal ({time.time() - t0:.0f}s); threshold {rep['threshold']:.4f}; "
          f"{len(rep['above_threshold'])} above it")
    top = sorted(rep["scores"].items(), key=lambda x: -x[1])[:a.top]
    for dom, p in top:
        print(f"  {p:.3f} {'ALERT ' if p >= rep['threshold'] else '      '}{dom}")
    for al in alerts:
        print(f"  {al['rule']['level']:7} {al['window']['start'][:19]} {al['entity'].get('source_ip')} "
              f"{al['domain']} ({al['lookups']} lookup(s))")
    if a.dry_run or a.baseline:
        print(f"{'baseline' if a.baseline else 'dry run'}: {len(alerts)} alert(s) not written")
        return
    es.indices.put_index_template(name="alerts", body=TEMPLATE)
    if alerts:
        bulk(es, ({"_index": DST, "_id": al["alert_id"], "_source": al} for al in alerts))
    print(f"{len(alerts)} alert(s) -> '{DST}'")

if __name__ == "__main__":
    main()
