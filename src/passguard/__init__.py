"""passguard: password strength auditing and secure generation.

Quick start::

    from passguard import analyze_password, generate_password

    print(analyze_password("Tr7$kQ9!mZ2#pL8x"))   # score 3-4, strong
    print(generate_password(16))                   # crypto-random, all classes
"""
from .core import (
    analyze_password,
    audit_lines,
    check_breach_local,
    entropy_for,
    fetch_breached,
    generate_password,
    sha1_range,
)

__version__ = "0.1.0"

__all__ = [
    "analyze_password",
    "audit_lines",
    "check_breach_local",
    "fetch_breached",
    "generate_password",
    "entropy_for",
    "sha1_range",
    "__version__",
]
