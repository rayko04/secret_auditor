# secret_auditor

A lightweight Python toolkit for finding hardcoded secrets in a git repository — before they get committed, and after the fact.

It wraps three well-known secret scanners into one workflow:

- **TruffleHog** — scans git history and the filesystem
- **Gitleaks** — scans git history and current files
- **detect-secrets** — scans current files via its Python API (not the CLI, since the CLI silently drops unverified secrets)

## Features

- One command to run all three scanners and merge their findings into a single `results.json`
- A git pre-commit hook that blocks commits containing secrets, checking only staged files
- Simple installer for the hook — no manual copying of scripts into `.git/hooks`

## Requirements

- Python 3
- `detect-secrets` (required): `pip install detect-secrets`
- `trufflehog` (optional, for `audit.py`): `yay -S trufflehog` (Arch) or see [TruffleHog docs](https://github.com/trufflesecurity/trufflehog)
- `gitleaks` (optional, for `audit.py`): `sudo pacman -S gitleaks` (Arch) or see [Gitleaks docs](https://github.com/gitleaks/gitleaks)

If `trufflehog` or `gitleaks` aren't found on `PATH`, `audit.py` skips them and reports the rest.

## Installation

```bash
git clone https://github.com/rayko04/secret_auditor.git
cd secret_auditor
pip install detect-secrets
```

## Usage

### Full repo scan

Scan the current directory:

```bash
python audit.py
```

Scan a specific repo:

```bash
python audit.py --path /path/to/repo
```

This runs all three scanners and writes a combined report to `results.json` inside the scanned repo, e.g.:

```json
{
  "truffleHog": { "findings": [...], "error": "" },
  "gitleaks":   { "findings": [...], "error": "" },
  "detect-secrets": { "findings": [...], "error": "" }
}
```

### Pre-commit hook

Install the hook once, from inside the target git repo:

```bash
python /path/to/secret_auditor/install_hook.py
```

This writes a `pre-commit` hook into `.git/hooks/` that calls `pre_commit_hook.py` before every commit. It:

1. Gets the list of staged files (`git diff --cached`)
2. Scans only files with extensions like `.py`, `.js`, `.ts`, `.env`, `.yaml`, `.json`, etc. using `detect-secrets`
3. Blocks the commit and prints the offending file/line if any secrets are found

Example blocked commit:

```
[hook] COMMIT BLOCKED — secrets detected:

  AWSKeyDetector -> config/settings.py line 12

Remove the secrets and use environment variables instead.
```

## Project structure

| File | Purpose |
|---|---|
| `audit.py` | Full repo/history scan using TruffleHog + Gitleaks + detect-secrets |
| `pre_commit_hook.py` | Hook logic — scans staged files only |
| `install_hook.py` | Installs `pre_commit_hook.py` into `.git/hooks/pre-commit` |
| `ci.yml` | CI workflow config for running scans automatically |

## Notes

- `audit.py` and `pre_commit_hook.py` never print raw secret values from `detect-secrets` — output is redacted (`[value redacted]`).
- TruffleHog runs with `--no-verification`, so unverified (not necessarily live) secrets are reported too — expect some false positives.
- Windows is supported for the hook installer (writes a `.cmd` wrapper instead of a shell script).

