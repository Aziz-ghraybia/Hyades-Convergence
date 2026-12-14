"""Run Kitsune (Mirsky et al., NDSS 2018) over a TSV capture and save the per-packet RMSE scores.

  python3 tools/models/kitsune/pcap_to_tsv.py mirai.pcap mirai.tsv
  python3 tools/models/kitsune/run_kitsune.py <Kitsune-py folder> mirai.tsv rmse.npy [--fallback] [--limit N]

<Kitsune-py folder>: the authors' code (github.com/ymirsky/Kitsune-py, MIT), e.g. the benchmark's
third_party/Kitsune-py. Authors' settings: maxAE 10, FMgrace 5,000, ADgrace 50,000. About 18 minutes
for the 764,137-packet Mirai capture on one CPU core. Needs numpy and scipy.
--fallback replaces SciPy's hierarchical clustering with contiguous feature groups (what the earlier
benchmark had to use on a locked-down machine).
"""
import argparse, os, sys, time, types
import numpy as np

ap = argparse.ArgumentParser()
ap.add_argument("kitsune_dir"); ap.add_argument("tsv"); ap.add_argument("out")
ap.add_argument("--fallback", action="store_true"); ap.add_argument("--limit", type=int, default=None)
a = ap.parse_args()

if not hasattr(np, "Inf"):
    np.Inf = np.inf                                   # the original code predates NumPy 2
# FeatureExtractor runs 'from scapy.all import *' (and gets 'sys' from it) even for TSV input, and
# netStat installs Cython's pyximport hook; neither is needed for TSV input with the pure-Python AfterImage.
sa = types.ModuleType("scapy.all"); sa.sys = sys
sys.modules["scapy"] = types.ModuleType("scapy"); sys.modules["scapy.all"] = sa
px = types.ModuleType("pyximport"); px.install = lambda *x, **k: None; sys.modules["pyximport"] = px
sys.path.insert(0, os.path.abspath(a.kitsune_dir))

from Kitsune import Kitsune
if a.fallback:
    import KitNET.corClust as corClust
    def contiguous(self, max_clust):
        max_clust = max(1, min(max_clust, self.n))
        return [list(range(s, min(s + max_clust, self.n))) for s in range(0, self.n, max_clust)]
    corClust.corClust.cluster = contiguous

K = Kitsune(a.tsv, a.limit or np.inf, 10, 5000, 50000)
scores, t0 = [], time.time()
while True:
    s = K.proc_next_packet()
    if s == -1:
        break
    scores.append(s)
    if len(scores) % 50000 == 0:
        print(len(scores), f"{time.time() - t0:.0f}s", flush=True)
np.save(a.out, np.array(scores, dtype=np.float64))
print("done", len(scores), f"{time.time() - t0:.0f}s")
