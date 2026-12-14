# Kitsune core (vendored)

From Kitsune-py by Yisroel Mirsky (https://github.com/ymirsky/Kitsune-py), MIT license (see LICENSE).
Only the parts used for live scoring: the incremental feature engine (`AfterImage.py`, `netStat.py`)
and the autoencoder ensemble (`KitNET/`). The file reader (`FeatureExtractor.py`, tshark / scapy) is
not needed: packets arrive from Kafka and `detection/kitsune_scorer.py` maps them the same way.

Changes to the original:
- `numpy.Inf` -> `numpy.inf` (removed in NumPy 2)
- `netStat.py`: the `pyximport` (Cython) hook is not installed; `AfterImage` is the plain-Python version
- Windows line endings converted
Nothing in the algorithm is changed. Scores are identical to the authors' code (checked on the Mirai
capture, see docs/MODELS.md).
