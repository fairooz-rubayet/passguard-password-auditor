"""Command-line interface: ``passguard``.

Usage:
    passguard check PASSWORD [--online]
    passguard generate [--length 16] [--count 3] [--no-symbols]
    passguard audit FILE
    passguard demo
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from .core import analyze_password, audit_lines, entropy_for, fetch_breached, generate_password


def _cmd_check(args) -> int:
    result = analyze_password(args.password)
    if args.online:
        try:
            result["breached_online"] = fetch_breached(args.password)
        except Exception as exc:  # network unavailable etc.
            print("error: online breach check failed (%s)" % exc, file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("length: %d  pool: %d  entropy: %.1f bits (adjusted %.1f)"
              % (result["length"], result["pool_size"],
                 result["entropy_bits"], result["adjusted_bits"]))
        print("score: %d/4 (%s)" % (result["score"], result["label"]))
        if result["common_password"]:
            print("WARNING: this is a common password - never reuse it.")
        if "breached_online" in result:
            print("breached (range lookup): %s" % result["breached_online"])
        for note in result["feedback"]:
            print("  - %s" % note)
    return 0


def _cmd_generate(args) -> int:
    symbols = not args.no_symbols
    for _ in range(args.count):
        pw = generate_password(length=args.length, symbols=symbols)
        print("%s  (%.1f bits)" % (pw, entropy_for(args.length, symbols)))
    return 0


def _cmd_audit(args) -> int:
    lines = Path(args.file).read_text(encoding="utf-8", errors="replace").splitlines()
    results = audit_lines(lines)
    if args.json:
        print(json.dumps(results, indent=2))
        return 0
    for r in results:
        print("%-12s len=%-3d score=%d/4 %-10s %.1f bits"
              % (r["masked"], r["length"], r["score"], r["label"], r["adjusted_bits"]))
    weak = sum(1 for r in results if r["score"] <= 1)
    print("audited %d passwords, %d weak (score <= 1)" % (len(results), weak))
    return 0


def _cmd_demo() -> int:
    print("passguard demo")
    print("-" * 64)
    samples = ["password", "aaaaaa", "abcd1234", "myPassword2024!",
               "correct horse battery staple", "Tr7$kQ9!mZ2#pL8x"]
    for pw in samples:
        r = analyze_password(pw)
        print("%-34s score=%d/4 %-10s adjusted=%.1f bits"
              % (pw, r["score"], r["label"], r["adjusted_bits"]))
    weak = analyze_password("password")
    strong = analyze_password("Tr7$kQ9!mZ2#pL8x")
    assert weak["score"] == 0 and strong["score"] >= 3
    print("-" * 64)
    print("generated samples:")
    for _ in range(3):
        pw = generate_password(16)
        assert len(pw) == 16
        print("  %s (%.1f bits)" % (pw, entropy_for(16)))
    print("demo OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="passguard", description="Password strength auditing and generation")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="analyze one password")
    p_check.add_argument("password")
    p_check.add_argument("--online", action="store_true",
                         help="also run a k-anonymity breach range lookup (network)")
    p_check.add_argument("--json", action="store_true")

    p_gen = sub.add_parser("generate", help="generate strong random passwords")
    p_gen.add_argument("--length", type=int, default=16)
    p_gen.add_argument("--count", type=int, default=1)
    p_gen.add_argument("--no-symbols", action="store_true")

    p_audit = sub.add_parser("audit", help="audit a file of candidate passwords (one per line)")
    p_audit.add_argument("file")
    p_audit.add_argument("--json", action="store_true")

    sub.add_parser("demo", help="guided examples")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "generate":
        return _cmd_generate(args)
    if args.command == "audit":
        return _cmd_audit(args)
    return _cmd_demo()


if __name__ == "__main__":
    sys.exit(main())
