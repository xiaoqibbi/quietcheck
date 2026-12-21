#!/usr/bin/env python3
"""quietcheck: scan a folder before you publish it.

Finds likely leaked secrets, personal data and oversized junk in a
project tree, using only the Python standard library. Values are
never printed, only their location and kind.
"""
import argparse
import json
import math
import os
import re
import sys
from collections import Counter

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
TEXT_EXT = {".py", ".js", ".ts", ".json", ".md", ".txt", ".env", ".yml",
            ".yaml", ".toml", ".ini", ".cfg", ".sh", ".html", ".css", ""}
RULES = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("openai-style-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("private-key-block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{20,}")),
    ("assigned-secret", re.compile(
        r"(?i)\b(api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*"
        r"['\"][^'\"]{8,}['\"]")),
    ("email-address", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")),
    ("cn-mobile", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("ipv4-address", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]
PLACEHOLDERS = ("example", "placeholder", "your-", "xxxx", "changeme",
                "localhost", "127.0.0.1", "0.0.0.0", "test@", "demo")


def entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((n / len(text)) * math.log2(n / len(text))
                for n in counts.values())


def looks_like_secret(token):
    token = token.strip("'\"")
    if len(token) < 24 or " " in token:
        return False
    kinds = sum(bool(re.search(p, token)) for p in
                (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return kinds >= 3 and entropy(token) > 4.2


def scan_file(path, rel):
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as fh:
            lines = fh.readlines()
    except (OSError, UnicodeDecodeError):
        return findings
    for number, line in enumerate(lines, 1):
        low = line.lower()
        for kind, pattern in RULES:
            if pattern.search(line) and not any(p in low for p in PLACEHOLDERS):
                findings.append({"file": rel, "line": number, "kind": kind})
        for token in re.split(r"[\s,;()\[\]{}<>]+", line):
            if looks_like_secret(token) and not any(
                    p in token.lower() for p in PLACEHOLDERS):
                findings.append({"file": rel, "line": number,
                                 "kind": "high-entropy-string"})
                break
    return findings


def scan(root, max_mb=5.0):
    findings, scanned, skipped = [], 0, 0
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in sorted(files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size > max_mb * 1024 * 1024:
                findings.append({"file": rel, "line": 0,
                                 "kind": "oversized-file",
                                 "mb": round(size / 1048576, 1)})
                skipped += 1
                continue
            if os.path.splitext(name)[1].lower() not in TEXT_EXT:
                skipped += 1
                continue
            scanned += 1
            findings.extend(scan_file(path, rel))
    seen, unique = set(), []
    for item in findings:
        key = (item["file"], item["line"], item["kind"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return {"root": os.path.abspath(root), "files_scanned": scanned,
            "files_skipped": skipped, "findings": unique}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan a folder for likely secrets before publishing.")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--max-mb", type=float, default=5.0)
    args = parser.parse_args(argv)
    if not os.path.isdir(args.path):
        print(f"quietcheck: not a directory: {args.path}", file=sys.stderr)
        return 2
    report = scan(args.path, args.max_mb)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["findings"]:
            where = item["file"] + (f":{item['line']}" if item["line"] else "")
            print(f"{where}  {item['kind']}")
        print(f"\n{len(report['findings'])} finding(s), "
              f"{report['files_scanned']} file(s) scanned, "
              f"{report['files_skipped']} skipped. Values never printed.")
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
