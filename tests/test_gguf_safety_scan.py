import hashlib, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "sample"))
from gguf_safety_scan import parse_header, scan

HERE = Path(__file__).parent.parent

class T(unittest.TestCase):
    def test_clean_sample_low(self):
        rep = scan(HERE / "sample/clean.gguf")
        self.assertEqual(rep["risk"], "low")
        self.assertEqual(rep["architecture"], "llama")
    def test_suspicious_sample_high(self):
        rep = scan(HERE / "sample/suspicious.gguf")
        self.assertEqual(rep["risk"], "high")
        msgs = " ".join(m for _, m in rep["findings"])
        self.assertIn("chat_template", msgs)
    def test_not_gguf(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"PK\x03\x04 not a model"); name = f.name
        self.assertEqual(scan(name)["risk"], "unreadable")
    def test_truncated(self):
        data = (HERE / "sample/clean.gguf").read_bytes()[:40]
        with self.assertRaises(ValueError):
            parse_header(data)
    def test_hash_match_and_mismatch(self):
        p = HERE / "sample/clean.gguf"
        good = hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertEqual(scan(p, good)["risk"], "low")
        self.assertEqual(scan(p, "0" * 64)["risk"], "high")
    def test_metadata_parsed(self):
        h = parse_header((HERE / "sample/clean.gguf").read_bytes())
        self.assertEqual(h["metadata"]["general.name"], "Tiny Demo")
        self.assertEqual(h["tensors"][0]["dims"], [16, 8])

if __name__ == "__main__":
    unittest.main()
