import json
import os
import shutil
import tempfile
import unittest

from sysdiag_forensics.engine import remediation_plan, run_scan
from sysdiag_forensics.ioc import IOCDatabase, default_database
from sysdiag_forensics.report import to_html, to_json
from sysdiag_forensics.tracev3 import lz4_block_decompress
from tests.make_sample import DIRNAME, build, pack


class SampleScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.archives = {}
        for name, infected in (("infected", True), ("clean", False)):
            src = os.path.join(cls.tmp, name)
            build(os.path.join(src, DIRNAME), infected)
            out = os.path.join(cls.tmp, f"{name}.tar.gz")
            pack(src, DIRNAME, out)
            cls.archives[name] = out
        cls.db = default_database()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_infected(self):
        res = run_scan(self.archives["infected"], self.db, deep_logs=True)
        titles = " | ".join(f.title for f in res.findings)
        self.assertEqual(res.verdict()[0], "critical")
        self.assertEqual(res.device.ios_version, "18.6.2")
        self.assertEqual(res.device.model, "iPhone15,2")
        for needle in ("sqwas.shapelie.com", "cdncounter.net", "roleaboutd", "bh",
                       "JavaScriptCore завантажено в системний демон mediaplaybackd",
                       "Збій WebKit і mediaplaybackd", "powerd", "<PlasmaLogger>", "STORAGE"):
            self.assertIn(needle, titles)
        jb = [f for f in res.findings if "/var/jb/" in f.title]
        self.assertTrue(jb and jb[0].severity == "low")
        keys = {s["key"] for s in remediation_plan(res)}
        self.assertTrue({"wipe_device", "rotate_credentials", "crypto_wallets"} <= keys)
        self.assertIn("<html", to_html(res))
        json.loads(to_json(res))

    def test_clean(self):
        res = run_scan(self.archives["clean"], self.db)
        self.assertNotIn(res.verdict()[0], ("critical", "high"))
        self.assertFalse([f for f in res.findings if f.category.startswith("IOC")])


class UnitTest(unittest.TestCase):
    def test_lz4(self):
        out = bytearray()
        lz4_block_decompress(bytes([0x35]) + b"abc" + bytes([3, 0]), out, 12)
        self.assertEqual(bytes(out), b"abcabcabcabc")
        out = bytearray()
        lz4_block_decompress(bytes([0x1F]) + b"x" + bytes([1, 0, 20]), out, 40)
        self.assertEqual(bytes(out), b"x" * 40)

    def test_stix2(self):
        bundle = {"type": "bundle", "objects": [
            {"type": "malware", "id": "malware--1", "name": "TestSpy"},
            {"type": "indicator", "id": "indicator--1", "pattern": "[domain-name:value = 'evil.example']"},
            {"type": "indicator", "id": "indicator--2", "pattern": "[process:name = 'spyd']"},
        ]}
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "t.stix2")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(bundle, fh)
            db = IOCDatabase()
            self.assertEqual(db.load_file(path), 2)
            rx = db.byte_regex()
            self.assertTrue(rx.search(b"x sub.evil.example y"))
            self.assertFalse(rx.search(b"notevil.example"))
            self.assertIn("spyd", db.process_map())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
