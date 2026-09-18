"""
Scans a git repository for hardcoded secrets using three tools:
  1. truffleHog     - scans git history + filesystem
  2. gitleaks       - scans git history + current files
  3. detect-secrets - scans current files via Python API

"""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import re
from pathlib import Path

SECRET_PATTERNS = {
    "AWS Access Key": re.compile(
        r"AKIA[0-9A-Z]{16}"
    ),

    "GitHub Token": re.compile(
        r"gh[pousr]_[A-Za-z0-9]{36,}"
    ),

    "Slack Token": re.compile(
        r"xox[baprs]-[A-Za-z0-9-]{10,}"
    ),

    "Stripe Live Key": re.compile(
        r"sk_live_[A-Za-z0-9]{20,}"
    ),

    "Google API Key": re.compile(
        r"AIza[0-9A-Za-z\-_]{35}"
    ),

    "Private Key": re.compile(
        r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
    ),

    "JWT": re.compile(
        r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
    ),
}

def run_regex_scan(repo_path):
    findings = []

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [
            d for d in dirs
            if d not in {
                ".git",
                ".venv",
                "venv",
                "__pycache__",
                "node_modules",
                "tests",
                "test",
                "fixtures",
                "examples",
            }
        ]

        for fname in files:

            path = os.path.join(root, fname)
            try:
                with open(
                    path,
                    "r",
                    encoding="utf-8",
                    errors="ignore"
                ) as f:
                    content = f.read()

            except Exception:
                continue

            for secret_type, pattern in SECRET_PATTERNS.items():
                for match in pattern.finditer(content):
                    findings.append({
                        "file": path,
                        "reason": secret_type,
                        "snippet": match.group()[:150],
                    })

    return findings, None

# Tool 1: truffleHog 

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


                source_meta = item.get("SourceMetadata", {}).get("Data", {})
                git_data  = source_meta.get("Git", {})
                file_data = source_meta.get("Filesystem", {})

                filepath = git_data.get("file") or file_data.get("file", "")

                if "/.git/" in filepath:
                    continue

                findings.append({
                    "file":    git_data.get("file") or file_data.get("file", "unknown"),
                    "commit":  git_data.get("commit", "")[:12],
                    "reason":  item.get("DetectorName", ""),
                    "snippet": item.get("Raw", "")[:150],
                })

    except Exception as e:
        return [], str(e)

    return findings, None


# Tool 2: gitleaks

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


# Tool 3: detect-secrets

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
                    
                    if s.get("type") == "Secret Keyword":
                        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            
                            line_num = s.get("line_number")
                            if line_num and line_num <= len(lines):
                                line = lines[line_num - 1]

                    matched = False
                    for pattern in SECRET_PATTERNS.values():
                        if pattern.search(line):
                            matched = True
                            break

                    if not matched:
                        continue
                    findings.append({
                        "file":    file_path,
                        "line":    s.get("line_number"),
                        "reason":  s.get("type", ""),
                        "snippet": "[value redacted]",
                    })

    except Exception as e:
        return [], str(e)

    return findings, None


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
        ("regex-scan", run_regex_scan),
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
