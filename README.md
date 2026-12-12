# ghost-chars

Your code review looked fine. That's the problem — some of it you can't see.

ghost-chars scans a repo for invisible and look-alike Unicode: zero-width
characters pasted in from a chat window, bidi controls that make code read
differently than it runs (the Trojan Source trick), Cyrillic letters
squatting inside Latin identifiers, non-breaking spaces where a space should
be. Stuff that sails through review because, visually, there is nothing there.

Standard-library Python, no dependencies. Point it at a directory:

```bash
git clone https://github.com/Doooo4love/ghost-chars
cd ghost-chars
pip install .
ghost-chars path/to/your/repo
```

Or skip the install:

```bash
python3 -m ghost_chars path/to/your/repo
```

Output looks like this (the example file is generated, because committing
actual invisible characters to git felt a bit too on the nose):

```bash
python3 examples/make_example.py
ghost-chars examples/bad.py
```

```
examples/bad.py:2:13  medium   zero-width       U+200B ZERO WIDTH SPACE - invisible; breaks string comparison and search
examples/bad.py:3:2   high     homoglyph        U+0430 CYRILLIC SMALL LETTER A - 'pаssword' mixes Latin with a look-alike letter; it is not the identifier it looks like
examples/bad.py:4:20  high     bidi-control     U+202E RIGHT-TO-LEFT OVERRIDE - can reorder how code reads vs. how it runs (Trojan Source)
examples/bad.py:5:18  low      odd-space        U+00A0 NO-BREAK SPACE - non-breaking space; looks like a regular space, isn't one

4 finding(s) in 1 file(s) scanned
```

## What it flags

- **Bidi controls** (U+202A–U+202E, U+2066–U+2069) — high severity. These
  reorder displayed text, so a reviewer and a compiler can honestly disagree
  about what a line says.
- **Homoglyph identifiers** — a token mixing Latin with Cyrillic/Greek
  look-alikes. `password` and `pаssword` are different variables. One of them
  is a bug, or worse. Pure Cyrillic words in comments are left alone.
- **Zero-width characters** — the classic copy-paste stowaway. They break
  string equality, search, and occasionally a parser, and you will stare at
  the line for twenty minutes before you think to check.
- **Odd spaces and fullwidth punctuation** — non-breaking spaces, ideographic
  spaces, a fullwidth semicolon. Low severity, mostly annoyance, occasionally
  a syntax error in a file that looks perfect.
- **Replacement characters** — evidence a file got decoded wrong at some point.

Exit code is 1 when anything at or above `--fail-on` (default: medium) turns
up, so it drops into CI as-is. `--format json` if you want to feed it to
something else. A line with a `ghost-ok` comment is skipped, for the rare
case where the weird character is there on purpose.

## Honest limitations

It is a scanner, not a proof. The homoglyph list covers the common
Cyrillic/Greek confusables, not the full Unicode confusables table. Emoji
sequences use zero-width joiners legitimately, so those are only low
severity — if your codebase is full of emoji strings, expect some noise at
that level and keep `--fail-on medium`. And it only reads UTF-8 text; binary
files are skipped.

If it flags something in your repo that turns out to be legitimate, an issue
with the example is genuinely useful. That's how the allowlist gets smarter.

## License

MIT
