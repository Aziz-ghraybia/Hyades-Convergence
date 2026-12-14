"""DeepLog evaluation tooling (tools/models/deeplog.py): log keys and the numpy LSTM. No PyTorch needed.
DeepLog is not part of the pipeline, so without numpy these tests are skipped, not failed."""
import json, os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools", "models"))
try:
    import numpy as np
    from deeplog import Model, log_key, PAD, UNK
except ImportError:
    np = None

@unittest.skipIf(np is None, "numpy not installed (only needed for the DeepLog evaluation tools)")
class Keys(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(log_key({"event": {"dataset": "sysmon", "code": "3"}, "process": {"name": "PowerShell.exe"}}),
                         "sysmon:3:powershell.exe")
        self.assertEqual(log_key({"event": {"dataset": "windows_security", "code": "4720"}}), "win:4720:-")
        self.assertIsNone(log_key({"event": {"dataset": "cisco_asa", "code": "106023"}}))

@unittest.skipIf(np is None, "numpy not installed (only needed for the DeepLog evaluation tools)")
class NumpyLSTM(unittest.TestCase):
    def model(self):
        """Tiny model whose output ignores the input: it always expects key 'b' first, then 'a'."""
        vocab, H, E = [PAD, UNK, "a", "b", "c"], 4, 3
        z = {"emb": np.random.rand(5, E).astype(np.float32), "fc_w": np.zeros((5, H), np.float32),
             "fc_b": np.array([0, 0, 2, 3, 1], np.float32)}
        for k, shape in (("w_ih0", (4 * H, E)), ("w_hh0", (4 * H, H)), ("b_ih0", (4 * H,)), ("b_hh0", (4 * H,))):
            z[k] = np.random.rand(*shape).astype(np.float32)
        meta = {"vocab": vocab, "window": 3, "top_g": 2, "layers": 1}
        path = os.path.join(tempfile.mkdtemp(), "m.npz")
        np.savez(path, meta=np.array(json.dumps(meta)), **z)
        return Model(path)
    def test_ranks_and_unseen(self):
        m = self.model()
        self.assertEqual(m.score(["b", "a", "c", "zzz"]), [1, 2, 3, None])
        self.assertEqual([f for f, _ in m.anomalous(["b", "a", "c", "zzz"])], [False, False, True, True])
    def test_lstm_matches_reference_step(self):
        m = self.model(); w_ih, w_hh, b = m.layers[0]
        x = m.emb[[0, 0, 2]]; h = np.zeros(4); c = np.zeros(4)
        for t in range(3):
            g = w_ih @ x[t] + w_hh @ h + b; i, f, gg, o = np.split(g, 4)
            sg = lambda v: 1 / (1 + np.exp(-v))
            c = sg(f) * c + sg(i) * np.tanh(gg); h = sg(o) * np.tanh(c)
        m.fc_w = np.eye(5, 4, dtype=np.float32); m.fc_b = np.zeros(5, np.float32)
        self.assertTrue(np.allclose(m.logits(np.array([[0, 0, 2]]))[0][:4], h, atol=1e-6))

if __name__ == "__main__":
    unittest.main()
