#!/usr/bin/env python3
"""Generate structured English Markdown release notes from Conventional Commits."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

COMMIT_HEADER_RE = re.compile(
    r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]+)\))?(?P<breaking>!)?:\s*(?P<desc>.+)$"
)

ARCHIVE_RE = re.compile(
    r"^zephyrd-(?P<tag>.+)-(?P<os>linux|windows)-(?P<arch>amd64|arm64)\.(?P<ext>tar\.gz|zip)$"
)

OS_LABELS = {
    "linux": "Linux",
    "windows": "Windows",
}

CATEGORY_ORDER = [
    ("breaking", "Breaking Changes"),
    ("feat", "Features"),
    ("fix", "Bug Fixes"),
    ("refactor", "Refactoring & Performance"),
    ("docs", "Documentation"),
    ("maint", "Tests & Maintenance"),
    ("other", "Other Changes"),
]

TYPE_TO_CATEGORY = {
    "feat": "feat",
    "fix": "fix",
    "refactor": "refactor",
    "perf": "refactor",
    "docs": "docs",
    "test": "maint",
    "chore": "maint",
    "ci": "maint",
    "build": "maint",
    "style": "maint",
    "revert": "fix",
}


def run_git(args: list[str], cwd: Path) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def ref_exists(ref: str, cwd: Path) -> bool:
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", ref],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


def find_previous_tag(tag: str, target_ref: str, cwd: Path) -> str | None:
    out = run_git(["tag", "--merged", target_ref, "--list", "v*", "--sort=-v:refname"], cwd)
    for line in out.splitlines():
        candidate = line.strip()
        if candidate and candidate != tag:
            return candidate
    return None


def collect_commits(prev_tag: str | None, target_ref: str, cwd: Path) -> list[tuple[str, str, str]]:
    rev_range = f"{prev_tag}..{target_ref}" if prev_tag else target_ref
    sep_field = "\x1f"
    sep_record = "\x1e"
    fmt = f"%h{sep_field}%s{sep_field}%b{sep_record}"
    out = run_git(["log", "--no-merges", f"--format={fmt}", rev_range], cwd)
    commits: list[tuple[str, str, str]] = []
    for record in out.split(sep_record):
        record = record.strip()
        if not record:
            continue
        parts = record.split(sep_field)
        if len(parts) < 2:
            continue
        short_sha = parts[0].strip()
        subject = parts[1].strip()
        body = parts[2].strip() if len(parts) > 2 else ""
        if short_sha and subject:
            commits.append((short_sha, subject, body))
    return commits


def format_entry(scope: str | None, desc: str, sha: str) -> str:
    clean_desc = desc.strip()
    if clean_desc:
        clean_desc = clean_desc[0].upper() + clean_desc[1:]
    if scope:
        return f"- **{scope}**: {clean_desc} (`{sha}`)"
    return f"- {clean_desc} (`{sha}`)"


def load_checksums(dist_dir: Path | None) -> dict[str, str]:
    checksums: dict[str, str] = {}
    if not dist_dir:
        return checksums
    sums_file = dist_dir / "SHA256SUMS.txt"
    if not sums_file.is_file():
        return checksums
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            checksums[parts[1].lstrip("*")] = parts[0]
    return checksums


def build_notes(
    tag: str,
    prev_tag: str | None,
    commits: list[tuple[str, str, str]],
    repo: str | None,
    dist_dir: Path | None,
) -> str:
    buckets: dict[str, list[str]] = {key: [] for key, _ in CATEGORY_ORDER}

    for sha, subject, body in commits:
        match = COMMIT_HEADER_RE.match(subject)
        has_breaking_footer = bool(
            re.search(r"^BREAKING[ -]CHANGE:\s*", body, flags=re.MULTILINE)
        )
        if match:
            ctype = match.group("type").lower()
            scope = match.group("scope")
            is_breaking = bool(match.group("breaking")) or has_breaking_footer
            desc = match.group("desc")
            entry = format_entry(scope, desc, sha)
            if is_breaking:
                buckets["breaking"].append(entry)
            cat = TYPE_TO_CATEGORY.get(ctype, "other")
            buckets[cat].append(entry)
        else:
            entry = format_entry(None, subject, sha)
            if has_breaking_footer:
                buckets["breaking"].append(entry)
            buckets["other"].append(entry)

    lines: list[str] = [
        f"## ZephyrVox CommunityServer {tag}",
        "",
    ]

    if prev_tag:
        lines.append(f"Changes since `{prev_tag}`:")
    else:
        lines.append("Initial tagged release of ZephyrVox CommunityServer.")
    lines.append("")

    has_sections = False
    for key, heading in CATEGORY_ORDER:
        items = buckets[key]
        if not items:
            continue
        has_sections = True
        lines.append(f"### {heading}")
        lines.append("")
        lines.extend(items)
        lines.append("")

    if not has_sections:
        lines.append("No user-facing changes recorded since the previous release.")
        lines.append("")

    if dist_dir and dist_dir.is_dir():
        checksums = load_checksums(dist_dir)
        files = sorted(
            p.name
            for p in dist_dir.iterdir()
            if p.is_file() and p.name != "SHA256SUMS.txt"
        )
        if files:
            lines.append("### Downloads")
            lines.append("")
            lines.append("| OS | Arch | Archive | SHA-256 |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for fname in files:
                m = ARCHIVE_RE.match(fname)
                os_label = OS_LABELS.get(m.group("os"), m.group("os")) if m else "-"
                arch_label = m.group("arch") if m else "-"
                digest = checksums.get(fname, "-")
                short_digest = f"`{digest[:16]}...`" if len(digest) >= 16 else f"`{digest}`"
                lines.append(f"| {os_label} | `{arch_label}` | `{fname}` | {short_digest} |")
            lines.append("")
            lines.append("Verify downloads with `SHA256SUMS.txt`:")
            lines.append("")
            lines.append("```sh")
            lines.append("sha256sum -c SHA256SUMS.txt")
            lines.append("```")
            lines.append("")

    if repo and prev_tag:
        lines.append(
            f"**Full Changelog**: https://github.com/{repo}/compare/{prev_tag}...{tag}"
        )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate English release notes.")
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v0.1.0)")
    parser.add_argument("--dist", default="", help="Optional dist directory containing archives and SHA256SUMS.txt")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""), help="GitHub repository (owner/name)")
    parser.add_argument("--output", default="", help="Output file path (defaults to stdout)")
    args = parser.parse_args()

    cwd = Path(__file__).resolve().parent.parent
    target_ref = args.tag if ref_exists(args.tag, cwd) else "HEAD"
    prev_tag = find_previous_tag(args.tag, target_ref, cwd)
    commits = collect_commits(prev_tag, target_ref, cwd)
    dist_dir = Path(args.dist) if args.dist else None
    notes = build_notes(
        tag=args.tag,
        prev_tag=prev_tag,
        commits=commits,
        repo=args.repo.strip() or None,
        dist_dir=dist_dir,
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(notes, encoding="utf-8")
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
