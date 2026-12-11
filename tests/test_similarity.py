import json, os
import pytest
from av.scanner import Scanner
from av.signatures import tlsh_of, _tlsh

pytestmark = pytest.mark.skipif(_tlsh is None, reason="py-tlsh not installed")


def test_variant_matches_fuzzy_signature(tmp_path):
    base = bytes((i * 7919) % 251 for i in range(20000))
    db = tmp_path / "s.json"
    json.dump({"version": "t", "signatures": [{"name": "Demo", "sha256": "0" * 64, "md5": "", "severity": "high", "mitre": "", "tlsh": tlsh_of(base)}]}, open(db, "w"))
    variant = bytearray(base); variant[-1] ^= 0xFF
    p = tmp_path / "v.bin"; p.write_bytes(bytes(variant))
    r = Scanner(signatures=str(db)).scan_file(str(p), "quick")
    assert r["signature"] and r["signature"]["matched_on"] == "tlsh"
    assert any(x["source"] == "Similarity" for x in r["reasons"])


def test_tiny_file_has_no_digest():
    assert tlsh_of(b"abc") is None
