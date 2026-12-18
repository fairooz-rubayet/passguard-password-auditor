# PassGuard

[![CI](https://github.com/fairooz-rubayet/passguard-password-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/fairooz-rubayet/passguard-password-auditor/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Password strength auditing with transparent entropy maths** — character-pool
scoring with explicit penalties for common passwords, dictionary words,
repeats, sequences and years; HIBP-style k-anonymity breach range checks
(local corpus or online by prefix only); and a `secrets`-based generator.
No passwords leave the machine unless you pass `--online`.

## Quick start

```bash
git clone https://github.com/fairooz-rubayet/passguard-password-auditor.git
cd passguard-password-auditor
pip install -e ".[test]"

passguard check 'Tr7$kQ9!mZ2#pL8x'          # strength + entropy + feedback
passguard check 'password' --online         # + breach range lookup (prefix only)
passguard generate --length 20 --count 3    # crypto-random passwords with bit counts
passguard audit candidates.txt              # audit a list (output masked)
passguard demo
```

```python
from passguard import analyze_password, generate_password, sha1_range

analyze_password("correct horse battery staple")  # excellent (long passphrase)
sha1_range("password")                            # ('5BAA6', '00321...') HIBP-style split
generate_password(16)                             # all character classes guaranteed
```

## How it works

```mermaid
flowchart LR
    PW[password] --> POOL[character pool size]
    POOL --> RAW[raw bits = len x log2 pool]
    PW --> PEN[penalties: common list, dictionary<br/>substrate, repeats, sequences, years]
    RAW --> ADJ[adjusted bits]
    PEN --> ADJ
    ADJ --> SCORE[score 0-4 + feedback]
    PW -. optional .-> RANGE[SHA-1 range lookup<br/>5-char prefix only]
```

Scoring bands (adjusted bits): `<28` very weak · `<36` weak · `<50` fair ·
`<75` strong · `≥75` excellent. The estimator is deliberately simple and
inspectable — see `src/passguard/core.py` for every penalty.

## Demo output

```text
$ passguard demo
password                           score=0/4 very weak  adjusted=8.0 bits
aaaaaa                             score=0/4 very weak  adjusted=2.0 bits
abcd1234                           score=1/4 weak       adjusted=35.4 bits
myPassword2024!                    score=3/4 strong     adjusted=74.5 bits
correct horse battery staple       score=4/4 excellent  adjusted=164.7 bits
Tr7$kQ9!mZ2#pL8x                   score=4/4 excellent  adjusted=105.1 bits
```

## Package layout

```text
src/passguard/
├── core.py   # entropy estimator, SHA-1 ranges, generator, audit
└── cli.py    # passguard check|generate|audit|demo
```

## Testing

```bash
pip install -e ".[test]"
pytest
```

**19 tests** cover pool/entropy maths, common-password and dictionary/repeat/
sequence penalties, SHA-1 range splitting against known digests, local and
mocked-online breach lookups, generator class/length guarantees, masked
audit output, and the full CLI.

## Limitations and future work

- Heuristic estimator, not a full zxcvbn model: targeted guessing curves
  and multi-word dictionary attacks are approximated, not simulated.
- The bundled common-password list is a small sample, not a full corpus;
  `--online` range checks cover breached corpora via the HIBP API shape.
- Argon2id/scrypt memory-hard KDFs are not needed here (no storage), but a
  password *vault* built on this estimator should use them.
- Audit input files likely contain secrets: keep them encrypted/at-rest
  protected and delete after use. Output masks passwords by design.

## License

[MIT](LICENSE)
