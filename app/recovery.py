"""Offline BIP39 seed phrase validation and batch backup scanning."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

VALID_LENGTHS = (12, 15, 18, 21, 24)
WORD_PATTERN = re.compile(r"^[a-z]+$")


class WordlistError(ValueError):
    """Raised when a BIP39 wordlist file cannot be used."""


@dataclass(frozen=True)
class Wordlist:
    """A BIP39 wordlist loaded from an external file."""

    words: tuple[str, ...]
    index: dict[str, int] = field(default_factory=dict, compare=False)

    @classmethod
    def load(cls, path: Path) -> "Wordlist":
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise WordlistError(f"cannot read wordlist: {path}") from exc
        words = tuple(line.strip() for line in raw.splitlines() if line.strip())
        if len(words) != 2048:
            raise WordlistError(f"wordlist must contain 2048 entries, found {len(words)}")
        if len(set(words)) != len(words):
            raise WordlistError("wordlist contains duplicate entries")
        return cls(words=words, index={word: i for i, word in enumerate(words)})

    def position(self, word: str) -> int:
        return self.index[word]

    def __len__(self) -> int:
        return len(self.words)


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of validating a single candidate seed phrase."""

    ok: bool
    word_count: int
    reason: str = ""
    fingerprint: str = ""


def normalize_phrase(phrase: str) -> list[str]:
    """Normalize a candidate phrase into lowercase NFKD words."""
    normalized = unicodedata.normalize("NFKD", phrase).lower()
    return [part for part in normalized.split() if part]


def _checksum_bits(wordlist: Wordlist, words: list[str]) -> tuple[int, int]:
    """Return (entropy_bits, checksum_bits) for a valid-length word list."""
    total_bits = len(words) * 11
    checksum_bits = total_bits // 33
    return total_bits - checksum_bits, checksum_bits


def _entropy_bytes(wordlist: Wordlist, words: list[str], entropy_bits: int) -> bytes:
    value = 0
    for word in words:
        value = (value << 11) | wordlist.position(word)
    shift = len(words) * 11 - entropy_bits
    return (value >> shift).to_bytes(entropy_bits // 8, "big")


def _checksum_ok(wordlist: Wordlist, words: list[str]) -> bool:
    entropy_bits, checksum_bits = _checksum_bits(wordlist, words)
    entropy = _entropy_bytes(wordlist, words, entropy_bits)
    digest = hashlib.sha256(entropy).digest()
    expected = digest[0] >> (8 - checksum_bits)
    value = 0
    for word in words:
        value = (value << 11) | wordlist.position(word)
    mask = (1 << checksum_bits) - 1
    return (value & mask) == expected


def _fingerprint(entropy: bytes) -> str:
    return hashlib.sha256(b"bip39:" + entropy).hexdigest()[:16]


def validate_phrase(phrase: str, wordlist: Wordlist) -> ValidationResult:
    """Validate a candidate phrase against the BIP39 format and checksum."""
    words = normalize_phrase(phrase)
    count = len(words)
    if count not in VALID_LENGTHS:
        return ValidationResult(False, count, "invalid word count")
    for word in words:
        if not WORD_PATTERN.match(word):
            return ValidationResult(False, count, f"malformed word: {word}")
        if word not in wordlist.index:
            return ValidationResult(False, count, f"unknown word: {word}")
    if not _checksum_ok(wordlist, words):
        return ValidationResult(False, count, "checksum mismatch")
    entropy_bits, _ = _checksum_bits(wordlist, words)
    entropy = _entropy_bytes(wordlist, words, entropy_bits)
    return ValidationResult(True, count, "", _fingerprint(entropy))


def derive_seed(phrase: str, passphrase: str = "") -> bytes:
    """Derive a 64-byte BIP39 seed from a validated phrase and passphrase."""
    normalized = " ".join(normalize_phrase(phrase))
    salt = "mnemonic" + unicodedata.normalize("NFKD", passphrase)
    return hashlib.pbkdf2_hmac(
        "sha512",
        normalized.encode("utf-8"),
        salt.encode("utf-8"),
        2048,
        dklen=64,
    )


@dataclass(frozen=True)
class ScanEntry:
    """One candidate phrase found while scanning a backup file."""

    source: str
    line_number: int
    result: ValidationResult


class BackupScanner:
    """Batch-scan wallet backup files for candidate seed phrases."""

    def __init__(self, wordlist: Wordlist) -> None:
        self.wordlist = wordlist

    def scan_text(self, text: str, source: str = "<memory>") -> list[ScanEntry]:
        entries: list[ScanEntry] = []
        for number, line in enumerate(text.splitlines(), start=1):
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            result = validate_phrase(candidate, self.wordlist)
            entries.append(ScanEntry(source, number, result))
        return entries

    def scan_file(self, path: Path) -> list[ScanEntry]:
        return self.scan_text(path.read_text(encoding="utf-8"), source=path.name)

    def scan_directory(self, base: Path) -> list[ScanEntry]:
        entries: list[ScanEntry] = []
        for path in sorted(base.rglob("*.txt")):
            entries.extend(self.scan_file(path))
        return entries

    def summarize(self, entries: list[ScanEntry]) -> dict[str, int]:
        valid = sum(1 for entry in entries if entry.result.ok)
        return {
            "total": len(entries),
            "valid": valid,
            "invalid": len(entries) - valid,
        }
