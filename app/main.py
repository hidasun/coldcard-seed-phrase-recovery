"""Command line interface for Coldcard Seed Phrase Recovery."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.recovery import (
    BackupScanner,
    Wordlist,
    WordlistError,
    derive_seed,
    validate_phrase,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coldcard-seed",
        description="Offline BIP39 validation and batch scanning of wallet backups.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="validate a single seed phrase")
    validate.add_argument("--wordlist", required=True, type=Path)
    validate.add_argument("--phrase", required=True)

    scan = sub.add_parser("scan", help="scan backup files for seed phrases")
    scan.add_argument("--wordlist", required=True, type=Path)
    scan.add_argument("--path", required=True, type=Path)

    derive = sub.add_parser("derive", help="derive a seed fingerprint from a phrase")
    derive.add_argument("--wordlist", required=True, type=Path)
    derive.add_argument("--phrase", required=True)
    derive.add_argument("--passphrase", default="")
    return parser


def _cmd_validate(args: argparse.Namespace) -> int:
    wordlist = Wordlist.load(args.wordlist)
    result = validate_phrase(args.phrase, wordlist)
    if result.ok:
        print(f"valid words={result.word_count} fingerprint={result.fingerprint}")
        return 0
    print(f"invalid words={result.word_count} reason={result.reason}")
    return 1


def _cmd_scan(args: argparse.Namespace) -> int:
    wordlist = Wordlist.load(args.wordlist)
    scanner = BackupScanner(wordlist)
    target = args.path
    entries = scanner.scan_directory(target) if target.is_dir() else scanner.scan_file(target)
    for entry in entries:
        status = "ok" if entry.result.ok else "fail"
        detail = entry.result.fingerprint or entry.result.reason
        print(f"{entry.source}:{entry.line_number} {status} {detail}")
    summary = scanner.summarize(entries)
    print(f"total={summary['total']} valid={summary['valid']} invalid={summary['invalid']}")
    return 0 if summary["invalid"] == 0 else 1


def _cmd_derive(args: argparse.Namespace) -> int:
    wordlist = Wordlist.load(args.wordlist)
    result = validate_phrase(args.phrase, wordlist)
    if not result.ok:
        print(f"invalid words={result.word_count} reason={result.reason}")
        return 1
    seed = derive_seed(args.phrase, args.passphrase)
    print(f"fingerprint={result.fingerprint} seed_bytes={len(seed)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "validate": _cmd_validate,
        "scan": _cmd_scan,
        "derive": _cmd_derive,
    }
    try:
        return handlers[args.command](args)
    except WordlistError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
