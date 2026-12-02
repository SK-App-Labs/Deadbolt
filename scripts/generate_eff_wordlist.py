#!/usr/bin/env python3
"""
One-time dev-machine generator that downloads the official EFF Large Wordlist (7,776 words),
validates its dice-roll indices, format, uniqueness, and canonical anchor words, and emits
8 bytecode-safe Kotlin chunk files under core/generator/src/commonMain/.../passphrase/.

This script is strictly a developer utility and is NEVER invoked at app runtime or during Gradle builds.
"""

from __future__ import annotations

import hashlib
import pathlib
import re
import sys
import urllib.request

EFF_URL = "https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt"
EXPECTED_COUNT = 7_776
CHUNK_COUNT = 8
WORDS_PER_CHUNK = EXPECTED_COUNT // CHUNK_COUNT  # 972
WORD_PATTERN = re.compile(r"^[a-z]+(-[a-z]+)*$")


def expected_dice_roll(index: int) -> str:
    digits = []
    n = index
    for _ in range(5):
        digits.append(str((n % 6) + 1))
        n //= 6
    return "".join(reversed(digits))


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    out_dir = (
        repo_root
        / "core"
        / "generator"
        / "src"
        / "commonMain"
        / "kotlin"
        / "com"
        / "skal"
        / "deadbolt"
        / "core"
        / "generator"
        / "passphrase"
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Downloading official EFF Large Wordlist from {EFF_URL} ...")
    with urllib.request.urlopen(EFF_URL, timeout=30) as response:
        raw_bytes = response.read()

    raw_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    raw_text = raw_bytes.decode("utf-8")
    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]

    if len(lines) != EXPECTED_COUNT:
        raise ValueError(f"Expected {EXPECTED_COUNT} lines, got {len(lines)}")

    words: list[str] = []
    seen: set[str] = set()

    for idx, line in enumerate(lines):
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"Malformed line at index {idx}: {line!r}")
        roll, word = parts
        expected_roll = expected_dice_roll(idx)
        if roll != expected_roll:
            raise ValueError(f"Dice roll mismatch at index {idx}: expected {expected_roll}, got {roll}")
        if not WORD_PATTERN.match(word):
            raise ValueError(f"Invalid word format at {roll}: {word!r}")
        if word in seen:
            raise ValueError(f"Duplicate word detected: {word!r}")
        seen.add(word)
        words.append(word)

    # Verify canonical EFF Large Wordlist anchors
    assert words[0] == "abacus", f"Expected index 0 == 'abacus', got {words[0]!r}"
    assert words[1] == "abdomen", f"Expected index 1 == 'abdomen', got {words[1]!r}"
    assert words[EXPECTED_COUNT - 1] == "zoom", f"Expected index 7775 == 'zoom', got {words[-1]!r}"

    canonical_joined = "\n".join(words)
    canonical_words_sha256 = hashlib.sha256(canonical_joined.encode("utf-8")).hexdigest()

    # Emit 8 chunk files (972 words each, ~7.8 KB per UTF-8 string constant)
    for chunk_idx in range(CHUNK_COUNT):
        start = chunk_idx * WORDS_PER_CHUNK
        end = start + WORDS_PER_CHUNK
        chunk_words = words[start:end]
        joined = "\\n".join(chunk_words)
        assert len(joined.encode("utf-8")) < 32_000, "Chunk exceeds safe JVM constant-pool margin"

        chunk_file = out_dir / f"EffLargeWordlistChunk{chunk_idx}.kt"
        chunk_file.write_text(
            "// AUTO-GENERATED from official EFF Large Wordlist (CC-BY-3.0). Do not edit manually.\n"
            f"// Source SHA-256: {raw_file_sha256}\n"
            "package com.skal.deadbolt.core.generator.passphrase\n\n"
            f'internal const val EFF_LARGE_WORDLIST_CHUNK_{chunk_idx}: String = "{joined}"\n',
            encoding="utf-8",
        )

    # Emit metadata + chunk registry file
    data_file = out_dir / "EffLargeWordlistData.kt"
    chunk_refs = ",\n        ".join(f"EFF_LARGE_WORDLIST_CHUNK_{i}" for i in range(CHUNK_COUNT))
    data_file.write_text(
        "// AUTO-GENERATED from official EFF Large Wordlist (CC-BY-3.0). Do not edit manually.\n"
        f"// Source URL: {EFF_URL}\n"
        f"// Source File SHA-256: {raw_file_sha256}\n"
        "package com.skal.deadbolt.core.generator.passphrase\n\n"
        "internal object EffLargeWordlistData {\n"
        f"    const val WORD_COUNT: Int = {EXPECTED_COUNT}\n"
        f'    const val CANONICAL_WORDS_SHA256: String = "{canonical_words_sha256}"\n\n'
        "    val CHUNKS: List<String> = listOf(\n"
        f"        {chunk_refs}\n"
        "    )\n"
        "}\n",
        encoding="utf-8",
    )

    print(f"Generated {CHUNK_COUNT} chunk files + EffLargeWordlistData.kt in {out_dir}")
    print(f"Source file SHA-256:     {raw_file_sha256}")
    print(f"Canonical words SHA-256: {canonical_words_sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
