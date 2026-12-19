"""Unit tests for the recovery engine."""

from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

from app.recovery import BackupScanner, Wordlist, derive_seed, validate_phrase

SAMPLE_WORDS = (
    "abandon", "ability", "able", "about", "above", "absent",
    "absorb", "abstract", "absurd", "abuse", "access", "accident",
)


def _build_wordlist(tmp: Path) -> Wordlist:
    words = list(SAMPLE_WORDS)
    filler = 2048 - len(words)
    words.extend(f"word{index:04d}" for index in range(filler))
    path = tmp / "wordlist.txt"
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return Wordlist.load(path)


def _valid_phrase(wordlist: Wordlist) -> str:
    """Build a 12-word phrase whose checksum matches BIP39 rules."""
    entropy = bytes(16)
    digest = hashlib.sha256(entropy).digest()
    checksum = digest[0] >> 4
    value = (int.from_bytes(entropy, "big") << 4) | checksum
    words = []
    for shift in range(11 * 11, -1, -11):
        words.append(wordlist.words[(value >> shift) & 0x7FF])
    return " ".join(words)


class ValidationTests(unittest.TestCase):
    def test_valid_phrase_passes_checksum(self) -> None:
        with self.subTest("checksum"):
            tmp = Path(self.id().replace(".", "_") + "_tmp")
            tmp.mkdir(exist_ok=True)
            try:
                wordlist = _build_wordlist(tmp)
                phrase = _valid_phrase(wordlist)
                result = validate_phrase(phrase, wordlist)
                self.assertTrue(result.ok)
                self.assertEqual(result.word_count, 12)
                self.assertEqual(len(result.fingerprint), 16)
                seed = derive_seed(phrase)
                self.assertEqual(len(seed), 64)
            finally:
                for child in tmp.iterdir():
                    child.unlink()
                tmp.rmdir()

    def test_rejects_unknown_word_and_bad_length(self) -> None:
        tmp = Path(self.id().replace(".", "_") + "_tmp")
        tmp.mkdir(exist_ok=True)
        try:
            wordlist = _build_wordlist(tmp)
            bad_word = " ".join(["abandon"] * 11 + ["notaword"])
            result = validate_phrase(bad_word, wordlist)
            self.assertFalse(result.ok)
            self.assertIn("unknown word", result.reason)
            short = validate_phrase("abandon ability able", wordlist)
            self.assertFalse(short.ok)
            self.assertEqual(short.reason, "invalid word count")
        finally:
            for child in tmp.iterdir():
                child.unlink()
            tmp.rmdir()

    def test_scanner_counts_valid_and_invalid_lines(self) -> None:
        tmp = Path(self.id().replace(".", "_") + "_tmp")
        tmp.mkdir(exist_ok=True)
        try:
            wordlist = _build_wordlist(tmp)
            phrase = _valid_phrase(wordlist)
            backup = tmp / "backup.txt"
            backup.write_text(f"# wallet backup\n{phrase}\nabandon ability able\n", encoding="utf-8")
            scanner = BackupScanner(wordlist)
            entries = scanner.scan_file(backup)
            summary = scanner.summarize(entries)
            self.assertEqual(summary["total"], 2)
            self.assertEqual(summary["valid"], 1)
            self.assertEqual(summary["invalid"], 1)
        finally:
            for child in tmp.iterdir():
                child.unlink()
            tmp.rmdir()


if __name__ == "__main__":
    unittest.main()
