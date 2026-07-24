<div align="center">

<img src="assets/secretguard-icon.png" alt="SecretGuard" width="96" height="96" />

# SecretGuard

### Stop secrets before they reach Git.

An open-source CLI that scans every commit **locally** and blocks API keys, tokens, and passwords the moment they appear — in under a second, before they ever reach a remote.

[![PyPI version](https://img.shields.io/pypi/v/secretguard-cli?color=00c48c&label=pypi)](https://pypi.org/project/secretguard-cli/)
[![Python](https://img.shields.io/pypi/pyversions/secretguard-cli?color=1f6feb)](https://pypi.org/project/secretguard-cli/)
[![Tests](https://img.shields.io/badge/tests-59%20passing-brightgreen)](#development)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-lightgrey)](#installation)

```bash
pip install secretguard-cli
```

</div>

---

<div align="center">
<img src="assets/terminal.png" alt="SecretGuard blocking a commit that contains an AWS key" width="620" />
</div>

---

## Why SecretGuard

Once a secret is committed, it lives in your Git history **forever** — even if you delete the line in the next commit. Automated bots scan public repositories continuously and find leaked keys within minutes, leading to cloud-bill abuse, data breaches, and account takeover.

The only fully reliable defense is to **never let the secret get committed in the first place.** That's exactly what SecretGuard does: it hooks into your commit, scans the staged changes on your machine, and blocks the commit if a secret is found.

## Features

- **Two-layer detection** — Regex patterns catch known formats (AWS, GitHub, Stripe, OpenAI, Google, JWT, DB URIs). A Shannon-entropy layer catches the random, unknown secrets no pattern anticipates.
- **Blocks at commit time** — A Git `pre-commit` hook stops the leak before history records it.
- **Local-first & private** — Everything runs on your machine. Your code never leaves the device. Zero telemetry.
- **Smart false-positive filter** — Emails, UUIDs, git hashes, semver, timestamps, and file paths look random but aren't secrets, so you're not blocked for nothing.
- **One-command setup** — `secretguard init` wires up the hooks. Works identically on Windows, macOS, and Linux.
- **Allowlist when you mean it** — Mark a placeholder or test fixture safe with `secretguard ignore`.
- **Secrets never stored raw** — Detections keep only a masked sample (e.g. `AK****************ES`).

## Installation

Requires **Python 3.9+** and **Git**.

```bash
pip install secretguard-cli
cd your-project
secretguard init
```

That's it — your commits are now protected.

Want the optional web dashboard (Flask + MongoDB)?

```bash
pip install "secretguard-cli[dashboard]"
```

## Usage

| Command | What it does |
| --- | --- |
| `secretguard init` | Install the hooks in the current repo |
| `secretguard scan` | Scan your staged changes |
| `secretguard scan .` | Audit the entire project tree |
| `secretguard status` | Show hook state and allowlist entries |
| `secretguard ignore <value>` | Mark a safe string as allowed |
| `secretguard uninstall` | Remove the hooks cleanly |

Every command returns a standard exit code — `0` clean, `1` secret found — so it drops straight into CI.

### Example

```console
$ git commit -m "ship payment fix"

SecretGuard ✕  secret detected — commit blocked

  config.py:42  AWS Access Key  AK****************ES

  move it to an env var, or:  secretguard ignore <value>
```

## How it works

```
 git commit  →  pre-commit hook  →  detection engine  →  block + warn
                                          │
                                   regex + entropy
                                          │
                                    (allowlist check)
```

1. The `pre-commit` hook reads your staged diff (`git diff --cached`).
2. Each candidate string runs through the **regex** layer (known providers) and the **entropy** layer (unknown/random secrets), after a structural filter removes non-secret shapes like emails and UUIDs.
3. If anything is flagged, the hook prints the file, line, and secret type, and exits non-zero — which aborts the commit.

## Allowlist

Create a `.secretguardignore` file in your repo root to mark safe values or paths:

```
# exact values
your_api_key_here
AKIAIOSFODNN7EXAMPLE

# glob paths
tests/*
```

Or add entries from the CLI:

```bash
secretguard ignore "AKIAIOSFODNN7EXAMPLE"
```

## Development

```bash
git clone https://github.com/Khari-Piyush/secret-guard
cd secret-guard
python -m venv venv && source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -e ".[dashboard]"
pytest        # 59 tests
```

## Roadmap

- [x] Regex + entropy detection engine
- [x] `pre-commit` hook with commit blocking
- [x] CLI (`init` · `scan` · `status` · `ignore` · `uninstall`)
- [x] Structural false-positive filter
- [x] Published to PyPI
- [ ] Optional ML classifier to push accuracy further
- [ ] `pre-push` + CI/GitHub Action backstops
- [ ] Full Git-history scanning

## Author

Built by **Piyush Khari** — [GitHub](https://github.com/Khari-Piyush)

## License

[MIT](LICENSE) © 2026 Piyush Khari
