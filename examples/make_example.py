"""Generate examples/bad.py with real invisible characters in it.

The bad file is generated instead of committed so this repo itself
stays clean under its own scanner.
"""
import os

lines = [
    "# looks totally normal, right?",
    "token = 'abc\u200bdef'",
    "p\u0430ssword = 'hunter2'",
    "access = 'user'  # \u202e ;nimda = 'resu'",
    "greeting = 'hello\u00a0world'",
]

path = os.path.join(os.path.dirname(__file__), "bad.py")
with open(path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
print("wrote", path)
