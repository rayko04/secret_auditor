"""
audit.py
--------
Scans a git repository for hardcoded secrets using three tools:
  1. truffleHog     - scans git history + filesystem (v3, --no-verification)
  2. gitleaks       - scans git history + current files
  3. detect-secrets - scans current files via Python API

Output: results.json saved inside the scanned repo folder.

USAGE:
  python audit.py                        # scan current folder
  python audit.py --path /path/to/repo   # scan a specific repo

REQUIREMENTS (Arch Linux):
  trufflehog     -> yay -S trufflehog
  gitleaks       -> sudo pacman -S gitleaks
  detect-secrets -> pip install detect-secrets
"""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


# ─── Tool 1: truffleHog ──────────────────────────────────────────────────────
# v3 syntax:
#   trufflehog git        -j --no-verification file://<path>  → git history
#   trufflehog filesystem -j --no-verification <path>         → current files
# --no-verification makes it report unverified secrets too (not just live ones)

def run_trufflehog(repo_path):
    if not shutil.which("trufflehog"):
        return [], "not found on PATH"

    findings = []

    try:
        cmds = [["trufflehog", "filesystem", "-j", "--no-verification", repo_path]]

        if (Path(repo_path) / ".git").exists():
            cmds.append(["trufflehog", "git", "-j", "--no-verification", f"file://{repo_path}"])

        for cmd in cmds:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
            )

            for line in result.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue

                # v3 JSON structure
                source_meta = item.get("SourceMetadata", {}).get("Data", {})
                git_data  = source_meta.get("Git", {})
                file_data = source_meta.get("Filesystem", {})

                findings.append({
                    "file":    git_data.get("file") or file_data.get("file", "unknown"),
                    "commit":  git_data.get("commit", "")[:12],
                    "reason":  item.get("DetectorName", ""),
                    "snippet": item.get("Raw", "")[:150],
                })

    except Exception as e:
        return [], str(e)

    return findings, None


# ─── Tool 2: gitleaks ────────────────────────────────────────────────────────
# gitleaks git    -s <path>  → scans full git commit history
# gitleaks detect -s <path>  → scans current files
# Both use -f json -r <file> for JSON output

def _run_gitleaks_cmd(cmd, repo_path):
    tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    tmp.close()

    try:
        subprocess.run(
            cmd + ["-f", "json", "-r", tmp.name, "--no-banner", "--exit-code", "0"],
            capture_output=True,
            timeout=120,
            cwd=repo_path,
        )

        content = Path(tmp.name).read_text(encoding="utf-8").strip()
        if not content or content == "null" or content == "[]":
            return []

        findings = []
        for item in json.loads(content):
            # gitleaks v8 uses capitalized keys (File, Commit, RuleID, Secret)
            findings.append({
                "file":    item.get("File", "unknown"),
                "commit":  (item.get("Commit") or "")[:12],
                "reason":  item.get("RuleID", ""),
                "snippet": (item.get("Secret") or item.get("Match") or "")[:150],
            })
        return findings

    except Exception:
        return []
    finally:
        os.unlink(tmp.name)


def run_gitleaks(repo_path):
    if not shutil.which("gitleaks"):
        return [], "not found on PATH"

    findings = []

    if (Path(repo_path) / ".git").exists():
        findings += _run_gitleaks_cmd(
            ["gitleaks", "git", "-s", repo_path], repo_path
        )

    findings += _run_gitleaks_cmd(
        ["gitleaks", "detect", "-s", repo_path], repo_path
    )

    return findings, None


# ─── Tool 3: detect-secrets ──────────────────────────────────────────────────
# Uses Python API directly — NOT the CLI.
# The CLI in v1.5+ silently drops unverified secrets giving 0 findings.
# The API has no such filter.

def run_detect_secrets(repo_path):
    try:
        from detect_secrets import SecretsCollection
        from detect_secrets.settings import default_settings
    except ImportError:
        return [], "not installed — run: pip install detect-secrets"

    findings = []

    try:
        with default_settings():
            secrets = SecretsCollection()

            for root, dirs, files in os.walk(repo_path):
                dirs[:] = [d for d in dirs if d not in {
                    ".git", "node_modules", "__pycache__", ".venv", "venv"
                }]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        secrets.scan_file(fpath)
                    except Exception:
                        continue

            for file_path, secret_list in secrets.json().items():
                for s in secret_list:
                    findings.append({
                        "file":    file_path,
                        "line":    s.get("line_number"),
                        "reason":  s.get("type", ""),
                        "snippet": "[value redacted]",
                    })

    except Exception as e:
        return [], str(e)

    return findings, None


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Scan a repo for hardcoded secrets.")
    parser.add_argument("--path", default=".", help="Path to the repo (default: current folder)")
    args = parser.parse_args()

    repo = str(Path(args.path).resolve())
    print(f"Scanning: {repo}\n")

    results = {}

    for tool_name, tool_fn in [
        ("truffleHog",     run_trufflehog),
        ("gitleaks",       run_gitleaks),
        ("detect-secrets", run_detect_secrets),
    ]:
        print(f"  Running {tool_name}...", end=" ", flush=True)
        findings, error = tool_fn(repo)

        if error:
            print(f"skipped ({error})")
        else:
            print(f"{len(findings)} finding(s)")

        results[tool_name] = {
            "findings": findings,
            "error":    error or "",
        }

    output_path = Path(repo) / "results.json"
    output_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    total = sum(len(v["findings"]) for v in results.values())
    print(f"\nDone. {total} total finding(s) -> {output_path}")


if __name__ == "__main__":
    main()
