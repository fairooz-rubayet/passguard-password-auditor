"""Tests for password analysis, breach ranges, generation and CLI."""
import hashlib
import json
import math

import pytest

from passguard import analyze_password, audit_lines, check_breach_local, fetch_breached, generate_password, sha1_range
from passguard.cli import main


class TestEntropy:
    def test_lowercase_only_pool(self):
        r = analyze_password("zqxwvkpmeb")
        assert r["pool_size"] == 26
        assert r["entropy_bits"] == pytest.approx(10 * math.log2(26), abs=0.2)

    def test_all_classes_pool(self):
        r = analyze_password("aB3!")
        assert r["pool_size"] == 26 + 26 + 10 + 33

    def test_empty(self):
        r = analyze_password("")
        assert r["score"] == 0 and r["entropy_bits"] == 0.0

    def test_common_password_flagged(self):
        r = analyze_password("password")
        assert r["common_password"] is True
        assert r["score"] == 0

    def test_strong_random_scores_high(self):
        r = analyze_password("Tr7$kQ9!mZ2#pL8x")
        assert r["score"] >= 3
        assert r["adjusted_bits"] >= 60

    def test_dictionary_penalty(self):
        weak = analyze_password("myPassword2024!")
        raw = weak["entropy_bits"]
        assert weak["adjusted_bits"] < raw - 10
        assert any("common word" in f for f in weak["feedback"])

    def test_repeat_and_sequence_penalties(self):
        assert analyze_password("aaaaaaaaaa")["adjusted_bits"] < 10
        assert analyze_password("abcd1234abcd1234")["adjusted_bits"] < \
            analyze_password("a9xk2mq7zp4wb8ty")["adjusted_bits"]


class TestBreachRange:
    def test_sha1_rangeKnown(self):
        prefix, suffix = sha1_range("password")
        digest = hashlib.sha1(b"password").hexdigest().upper()
        assert prefix == digest[:5] == "5BAA6"
        assert suffix == digest[5:]

    def test_check_breach_local(self):
        corpus = {hashlib.sha1(b"hunter2").hexdigest().upper()}
        assert check_breach_local("hunter2", corpus) is True
        assert check_breach_local("Tr7$kQ9!mZ2#pL8x", corpus) is False

    def test_fetch_breached_with_mock_opener(self):
        prefix, suffix = sha1_range("hunter2")
        body = ("J00AA:1\n%s:3\nZZZZZ:1\n" % suffix).encode()
        seen = {}

        def opener(url):
            seen["url"] = url
            return body

        assert fetch_breached("hunter2", opener=opener) is True
        assert seen["url"].endswith("/" + prefix)
        assert fetch_breached("not-in-body", opener=lambda url: b"AAAAA:1\n") is False


class TestGenerator:
    def test_length_and_classes(self):
        for _ in range(20):
            pw = generate_password(16)
            assert len(pw) == 16
            assert any(c.islower() for c in pw)
            assert any(c.isupper() for c in pw)
            assert any(c.isdigit() for c in pw)
            assert any(not c.isalnum() for c in pw)

    def test_no_symbols(self):
        pw = generate_password(12, symbols=False)
        assert all(c.isalnum() for c in pw)
        assert len(pw) == 12

    def test_too_short_raises(self):
        with pytest.raises(ValueError):
            generate_password(3)

    def test_generated_scores_reasonable(self):
        r = analyze_password(generate_password(20))
        assert r["score"] >= 3


class TestAuditAndCli:
    def test_audit_lines(self):
        results = audit_lines(["password\n", "Tr7$kQ9!mZ2#pL8x\n", "\n"])
        assert len(results) == 2
        assert results[0]["masked"] == "p***"

    def test_cli_demo(self, capsys):
        assert main(["demo"]) == 0
        out = capsys.readouterr().out
        assert "demo OK" in out and "score=0/4" in out

    def test_cli_check_json(self, capsys):
        assert main(["check", "Tr7$kQ9!mZ2#pL8x", "--json"]) == 0
        data = json.loads(capsys.readouterr().out)
        assert data["score"] >= 3

    def test_cli_generate(self, capsys):
        assert main(["generate", "--length", "12", "--count", "2"]) == 0
        lines = capsys.readouterr().out.strip().splitlines()
        assert len(lines) == 2
        assert all(len(ln.split()[0]) == 12 for ln in lines)

    def test_cli_audit_file(self, tmp_path, capsys):
        f = tmp_path / "pw.txt"
        f.write_text("password\nTr7$kQ9!mZ2#pL8x\n", encoding="utf-8")
        assert main(["audit", str(f)]) == 0
        out = capsys.readouterr().out
        assert "audited 2 passwords" in out
        assert "Tr7$kQ9!mZ2#pL8x" not in out  # masked in output
