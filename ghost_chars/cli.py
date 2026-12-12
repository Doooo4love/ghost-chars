import argparse
import json
import os
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".woff", ".woff2",
              ".ico", ".mp3", ".mp4", ".pyc", ".so", ".dylib", ".dll", ".exe", ".class"}

# codepoint -> (kind, severity, why it matters)
SUSPECTS = {}
for cp in range(0x202A, 0x202F):
    SUSPECTS[cp] = ("bidi-control", "high", "can reorder how code reads vs. how it runs (Trojan Source)")
for cp in range(0x2066, 0x206A):
    SUSPECTS[cp] = ("bidi-control", "high", "can reorder how code reads vs. how it runs (Trojan Source)")
SUSPECTS.update({
    0x200B: ("zero-width", "medium", "invisible; breaks string comparison and search"),
    0x200C: ("zero-width", "medium", "invisible; breaks string comparison and search"),
    0x200D: ("zero-width", "low", "usually an emoji joiner; suspicious inside identifiers or strings"),
    0x2060: ("zero-width", "medium", "invisible word joiner"),
    0xFEFF: ("zero-width", "medium", "byte-order mark in the middle of a file"),
    0x00AD: ("soft-hyphen", "medium", "invisible until rendered"),
    0x180E: ("zero-width", "medium", "invisible Mongolian vowel separator"),
    0x00A0: ("odd-space", "low", "non-breaking space; looks like a regular space, isn't one"),
    0x202F: ("odd-space", "low", "narrow non-breaking space"),
    0x205F: ("odd-space", "low", "medium mathematical space"),
    0x3000: ("odd-space", "low", "ideographic space"),
    0xFFFD: ("replacement-char", "medium", "file was probably decoded with the wrong encoding once"),
})
for cp in range(0x2000, 0x200B):
    SUSPECTS.setdefault(cp, ("odd-space", "low", "unicode space that is not an ASCII space"))

# Cyrillic / Greek letters that pass for Latin ones at a glance.
LOOKALIKES = {chr(cp) for cp in (
    0x0430, 0x0435, 0x043E, 0x0440, 0x0441, 0x0445, 0x0443,  # Cyrillic a e o p c x y
    0x0410, 0x0412, 0x0415, 0x041A, 0x041C, 0x041D, 0x041E, 0x0420, 0x0421, 0x0422, 0x0425,
    0x0456, 0x0458, 0x0455, 0x04BB, 0x0501, 0x051D,
    0x0391, 0x0392, 0x0395, 0x0397, 0x0399, 0x039A, 0x039C, 0x039D, 0x039F, 0x03A1, 0x03A4, 0x03A7, 0x0396,
    0x03BA, 0x03BD, 0x03BF, 0x03C1, 0x03C4, 0x03C5, 0x03C7,
)}
IDENT = re.compile(r"[^\W\d]\w*", re.UNICODE)
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    path: str
    line: int
    column: int
    kind: str
    severity: str
    codepoint: str
    name: str
    detail: str


def scan_text(text, path="<text>"):
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "ghost-ok" in line:
            continue
        for col, ch in enumerate(line, 1):
            cp = ord(ch)
            if cp in SUSPECTS:
                if cp == 0xFEFF and lineno == 1 and col == 1:
                    continue  # a BOM at the very start is normal
                kind, severity, why = SUSPECTS[cp]
                findings.append(Finding(path, lineno, col, kind, severity,
                                        "U+%04X" % cp, unicodedata.name(ch, "?"), why))
            elif 0xFF01 <= cp <= 0xFF5E:
                findings.append(Finding(path, lineno, col, "fullwidth", "low",
                                        "U+%04X" % cp, unicodedata.name(ch, "?"),
                                        "fullwidth form of %r" % chr(cp - 0xFEE0)))
        for m in IDENT.finditer(line):
            token = m.group(0)
            if any(c in LOOKALIKES for c in token) and any(c.isascii() and c.isalpha() for c in token):
                bad = next(c for c in token if c in LOOKALIKES)
                findings.append(Finding(
                    path, lineno, m.start() + token.index(bad) + 1, "homoglyph", "high",
                    "U+%04X" % ord(bad), unicodedata.name(bad, "?"),
                    "%r mixes Latin with a look-alike letter; it is not the identifier it looks like" % token))
    return findings


def iter_files(paths):
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in sorted(files):
                    if os.path.splitext(name)[1].lower() not in BINARY_EXT:
                        yield os.path.join(root, name)


def scan_paths(paths):
    findings, scanned = [], 0
    for path in iter_files(paths):
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "\x00" in text:
            continue
        scanned += 1
        findings.extend(scan_text(text, path))
    return findings, scanned


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ghost-chars",
                                 description="Find invisible and look-alike Unicode in source code.")
    ap.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "never"], default="medium",
                    help="exit 1 when a finding at or above this severity exists (default: medium)")
    args = ap.parse_args(argv)

    findings, scanned = scan_paths(args.paths)
    if args.format == "json":
        print(json.dumps({"files_scanned": scanned,
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print("%s:%d:%d  %-8s %-16s %s %s - %s" % (
                f.path, f.line, f.column, f.severity, f.kind, f.codepoint, f.name, f.detail))
        print("\n%d finding(s) in %d file(s) scanned" % (len(findings), scanned))
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
