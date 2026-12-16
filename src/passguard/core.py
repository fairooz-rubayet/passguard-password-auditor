"""Password strength estimation, breach-range lookups, generation.

The estimator is intentionally transparent (no ML, no zxcvbn data
files): raw entropy from the active character pool, minus explicit
penalties for common passwords, dictionary substrings, repeats,
sequences and years.  It is a guide for choosing better passwords,
not a guarantee: always prefer a password manager with unique
random passphrases.
"""
from __future__ import annotations

import hashlib
import math
import re
import secrets
import string
from typing import Callable, Iterable, List, Optional, Set

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345678", "12345", "1234567890",
    "qwerty", "abc123", "111111", "password1", "123123", "admin", "letmein",
    "welcome", "monkey", "dragon", "football", "iloveyou", "sunshine",
    "princess", "shadow", "superman", "trustno1", "computer", "michelle",
    "jennifer", "freedom", "whatever", "baseball", "soccer", "hockey",
    "michael", "charlie", "andrew", "daniel", "ashley", "bailey", "passw0rd",
    "p@ssw0rd", "changeme", "secret", "default", "test1234",
}

_L33T = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "$": "s", "@": "a", "!": "i", "+": "t"})
_SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789",
              "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def _pool_size(password: str) -> int:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any((not c.isalnum()) for c in password):
        pool += 33  # printable punctuation + space
    return pool


def _longest_run(text: str, key) -> int:
    best = cur = 1
    for i in range(1, len(text)):
        cur = cur + 1 if key(text[i - 1], text[i]) else 1
        best = max(best, cur)
    return best if text else 0


def _sequence_penalty(pw_lower: str) -> float:
    penalty = 0.0
    for seq in _SEQUENCES:
        pos = {c: i for i, c in enumerate(seq)}
        run = 1
        best = 1
        prev = None
        direction = 0
        for ch in pw_lower:
            if ch not in pos:
                run, prev, direction = 1, None, 0
                continue
            idx = pos[ch]
            if prev is not None and abs(idx - prev) == 1:
                step_dir = 1 if idx > prev else -1
                run = run + 1 if (direction == step_dir or direction == 0) else 2
                direction = step_dir
            else:
                run, direction = 1, 0
            prev = idx
            best = max(best, run)
        if best >= 4:
            penalty += (best - 2) * 3.0
    return penalty


def analyze_password(password: str) -> dict:
    """Estimate strength; returns bits, score 0-4, label and feedback."""
    feedback: List[str] = []
    if not password:
        return {"length": 0, "pool_size": 0, "entropy_bits": 0.0,
                "adjusted_bits": 0.0, "score": 0, "label": "very weak",
                "common_password": False, "feedback": ["password is empty"]}
    pool = _pool_size(password)
    raw = len(password) * math.log2(pool) if pool else 0.0
    adjusted = raw
    lowered = password.lower()
    normalized = lowered.translate(_L33T)
    common = lowered in COMMON_PASSWORDS or normalized in COMMON_PASSWORDS
    if common:
        adjusted = min(adjusted, 8.0)
        feedback.append("found in a common-password list")
    else:
        hits = [w for w in COMMON_PASSWORDS
                if len(w) >= 4 and w in normalized]
        if hits:
            adjusted -= 18.0 * min(2, len(hits))
            feedback.append("contains a common word (%s)" % ", ".join(sorted(hits)[:2]))
    run = _longest_run(password, lambda a, b: a == b)
    if run >= 3:
        adjusted -= (run - 2) * 4.0
        feedback.append("repeated characters")
    seq_pen = _sequence_penalty(normalized)
    if seq_pen:
        adjusted -= seq_pen
        feedback.append("keyboard/alphabet sequence")
    if re.search(r"(19|20)\d\d", password):
        adjusted -= 6.0
        feedback.append("contains a year")
    if len(set(password)) == 1:
        adjusted = min(adjusted, 2.0)
        feedback.append("all characters identical")
    if len(password) < 8:
        feedback.append("shorter than 8 characters")
    classes = sum([any(c.islower() for c in password),
                   any(c.isupper() for c in password),
                   any(c.isdigit() for c in password),
                   any(not c.isalnum() for c in password)])
    if classes < 3:
        feedback.append("mix character classes (case, digits, symbols)")
    adjusted = max(0.0, adjusted)
    if adjusted < 28:
        score, label = 0, "very weak"
    elif adjusted < 36:
        score, label = 1, "weak"
    elif adjusted < 50:
        score, label = 2, "fair"
    elif adjusted < 75:
        score, label = 3, "strong"
    else:
        score, label = 4, "excellent"
    return {"length": len(password), "pool_size": pool,
            "entropy_bits": round(raw, 1), "adjusted_bits": round(adjusted, 1),
            "score": score, "label": label, "common_password": common,
            "feedback": feedback}


def sha1_range(password: str) -> tuple:
    """(prefix5, suffix35) of the uppercase SHA-1, for range lookups."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def check_breach_local(password: str, corpus_hashes: Set[str]) -> bool:
    """True when the password's SHA-1 is in a local uppercase corpus."""
    digest = (sha1_range(password)[0] + sha1_range(password)[1])
    return digest in {h.upper() for h in corpus_hashes}


def range_url(prefix: str) -> str:
    return "https://api.pwnedpasswords.com/range/%s" % prefix


def fetch_breached(password: str, opener=None) -> bool:
    """k-anonymity range lookup: only the 5-char prefix leaves the machine.

    ``opener(url) -> bytes`` is injectable for tests; the default uses
    urllib with a timeout.
    """
    prefix, suffix = sha1_range(password)
    if opener is None:
        import urllib.request
        opener = lambda url: urllib.request.urlopen(url, timeout=10).read()
    body = opener(range_url(prefix)).decode("utf-8", "replace")
    for line in body.splitlines():
        if line.split(":")[0].strip().upper() == suffix:
            return True
    return False


def entropy_for(length: int, symbols: bool = True) -> float:
    alphabet = string.ascii_letters + string.digits + (string.punctuation if symbols else "")
    return round(length * math.log2(len(alphabet)), 1)


def generate_password(length: int = 16, symbols: bool = True) -> str:
    """Cryptographically secure password with every selected class present."""
    if length < 4:
        raise ValueError("length must be at least 4")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(string.punctuation)
    alphabet = "".join(groups)
    chars = [secrets.choice(g) for g in groups]
    chars += [secrets.choice(alphabet) for _ in range(length - len(groups))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def audit_lines(lines: Iterable[str]) -> List[dict]:
    """Analyze an iterable of candidate passwords (skips blank lines)."""
    out = []
    for line in lines:
        pw = line.rstrip("\n")
        if pw.strip() == "":
            continue
        result = analyze_password(pw)
        result["masked"] = (pw[0] + "***") if pw else ""
        out.append(result)
    return out
