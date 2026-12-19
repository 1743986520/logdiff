#!/usr/bin/env python3
"""Code Olympics Winter Championship 2026: the Sprint line counter.

Run it in your repository:   python3 sprint_count.py [path]
Standard library only. It prints each counted file and the total against 300.

What counts: every non-blank, non-comment line of source code you wrote.
A line longer than 120 characters counts as several (length / 120, rounded up).
What is free: tests, README and docs, config and data files, lock files.
Python docstrings count as comments. Tests are files in a test, tests, spec, specs
or __tests__ directory, or named like test_x, x_test, x.test or x.spec.
"""
import ast
import io
import math
import os
import re
import subprocess
import sys
import tokenize

LIMIT, WIDTH = 300, 120
C = (["//"], [("/*", "*/")])
HASH = (["#"], [])
SYNTAX = {
    **{e: C for e in "c h cc cpp cxx hpp hh cs java js mjs cjs jsx ts mts cts tsx go rs swift kt kts scala dart zig v d m mm groovy gleam glsl wgsl sol odin proto scss less".split()},
    **{e: HASH for e in "sh bash zsh fish pl pm tcl ex exs cr awk r gd mojo".split()},
    "rb": (["#"], [("=begin", "=end")]), "jl": (["#"], [("#=", "=#")]), "nim": (["#"], [("#[", "]#")]),
    "php": (["//", "#"], [("/*", "*/")]), "ps1": (["#"], [("<#", "#>")]),
    "lua": (["--"], [("--[[", "]]")]), "sql": (["--"], [("/*", "*/")]),
    "hs": (["--"], [("{-", "-}")]), "elm": (["--"], [("{-", "-}")]), "adb": (["--"], []), "ads": (["--"], []),
    "ml": ([], [("(*", "*)")]), "mli": ([], [("(*", "*)")]), "pas": (["//"], [("(*", "*)"), ("{", "}")]),
    "fs": (["//"], [("(*", "*)")]), "fsx": (["//"], [("(*", "*)")]),
    "erl": (["%"], []), "clj": ([";"], []), "cljs": ([";"], []), "lisp": ([";"], [("#|", "|#")]),
    "scm": ([";"], [("#|", "|#")]), "rkt": ([";"], [("#|", "|#")]), "el": ([";"], []),
    "asm": ([";"], []), "s": (["#", ";", "//"], [("/*", "*/")]), "f90": (["!"], []), "bas": (["'"], []), "vb": (["'"], []),
    "css": ([], [("/*", "*/")]), "html": ([], [("<!--", "-->")]), "htm": ([], [("<!--", "-->")]),
    "vue": (["//"], [("<!--", "-->"), ("/*", "*/")]), "svelte": (["//"], [("<!--", "-->"), ("/*", "*/")]),
    "astro": (["//"], [("<!--", "-->"), ("/*", "*/")]),
}
NO_STRINGS = {"html", "htm", "vue", "svelte", "astro", "bas", "vb"}
FREE = set("""md mdx rst txt adoc json jsonl yaml yml toml ini cfg conf env lock xml csv tsv log svg png jpg jpeg gif webp
ico pdf mp3 mp4 wav woff woff2 ttf otf sum mod gradle properties editorconfig gitignore gitattributes cabal gemspec""".split())
SKIP_DIRS = {".git", "node_modules", "vendor", "target", "build", "dist", "__pycache__", ".venv", "venv"}
TEST_DIRS = {"test", "tests", "spec", "specs", "__tests__"}
TEST_NAME = re.compile(r"^(test_.*|.*_test|.*_spec|.*\.test|.*\.spec)$", re.I)
SHEBANG = {"python": "py", "node": "js", "ruby": "rb", "perl": "pl", "bash": "sh", "sh": "sh", "zsh": "sh", "lua": "lua"}


def python_lines(src):
    """Line numbers that hold code, or None when the file does not parse."""
    try:
        tree, code = ast.parse(src), set()
        for t in tokenize.generate_tokens(io.StringIO(src).readline):
            if t.type not in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER):
                code.update(range(t.start[0], t.end[0] + 1))
    except (SyntaxError, ValueError, tokenize.TokenError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and ast.get_docstring(node, clean=False) is not None:
            doc = node.body[0]
            others = {n.lineno for n in ast.walk(tree) if isinstance(n, ast.stmt) and n is not doc}
            code -= set(range(doc.lineno, doc.end_lineno + 1)) - others
    return code


def generic_lines(src, ext):
    singles, blocks = SYNTAX[ext]
    code, line, i, n, close, quote = set(), 1, 0, len(src), None, None
    while i < n:
        ch = src[i]
        if ch == "\n":
            line, i = line + 1, i + 1
            if quote and quote != "`":
                quote = None
        elif close:
            if src.startswith(close, i):
                i, close = i + len(close), None
            else:
                i += 1
        elif quote:
            code.add(line)
            if ch == "\\" and i + 1 < n and src[i + 1] != "\n":
                i += 2
            else:
                quote, i = (None if ch == quote else quote), i + 1
        elif ch.isspace():
            i += 1
        elif (pair := next((b for b in blocks if src.startswith(b[0], i)), None)):
            close, i = pair[1], i + len(pair[0])
        elif any(src.startswith(s, i) for s in singles) and not (ext in ("sh", "bash", "zsh", "pl", "pm") and ch == "#" and i and not src[i - 1].isspace()):
            end = src.find("\n", i)
            i = n if end < 0 else end
        else:
            code.add(line)
            literal = re.match(r"'(\\[^\n]{1,10}?|[^\\'\n])'", src[i:i + 14]) if ch == "'" else None
            if literal:
                i += literal.end()
                continue
            if ext not in NO_STRINGS and (ch == '"' or ch == "`" and ext in ("js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "go")
                                          or ch == "'" and ext not in ("rs", "hs", "elm", "ml", "mli", "fs", "fsx", "clj", "cljs", "lisp", "scm", "rkt", "el", "scala", "adb", "ads")):
                quote = ch
            i += 1
    return code


def files(root):
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-co", "--exclude-standard", "-z"], capture_output=True, check=True).stdout
        names = [x.decode("utf-8", "replace") for x in out.split(b"\0") if x]
    except (OSError, subprocess.CalledProcessError):
        names = [os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs]
    return sorted(x for x in names if not SKIP_DIRS & set(x.split(os.sep)[:-1]) and os.path.isfile(os.path.join(root, x)))


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        sys.exit(__doc__)
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    if not os.path.isdir(root):
        sys.exit(f"not a directory: {root}")
    total, by_hand, tests = 0, [], 0
    for name in files(root):
        base = os.path.basename(name)
        if base == "sprint_count.py":
            continue
        stem, ext = os.path.splitext(base)
        ext = ext[1:].lower()
        with open(os.path.join(root, name), "rb") as fh:
            raw = fh.read()
        if not ext and raw.startswith(b"#!"):
            words = re.findall(rb"[a-z]+", raw.split(b"\n", 1)[0])
            ext = next((SHEBANG[w.decode()] for w in reversed(words) if w.decode() in SHEBANG), "")
        if TEST_DIRS & {p.lower() for p in name.split(os.sep)[:-1]} or TEST_NAME.match(stem):
            tests += 1
            continue
        if ext != "py" and ext not in SYNTAX:
            if ext not in FREE and not base.startswith(".") and b"\0" not in raw[:4096] and raw.strip() and \
                    base.lower() not in ("license", "makefile", "dockerfile", "readme", "gemfile", "rakefile", "notice", "copying"):
                by_hand.append(name)
            continue
        src = raw.decode("utf-8-sig", "replace").replace("\r\n", "\n").replace("\r", "\n")
        code = python_lines(src) if ext == "py" else generic_lines(src, ext)
        rows = src.split("\n")
        if code is None:
            by_hand.append(name + " (does not parse as Python 3)")
            code = {k for k, r in enumerate(rows, 1) if r.strip() and not r.strip().startswith("#")}
        lengths = [len(rows[k - 1].rstrip()) for k in code if k <= len(rows) and rows[k - 1].strip()]
        count = sum(max(1, math.ceil(x / WIDTH)) for x in lengths)
        extra = count - len(lengths)
        total += count
        print(f"{count:6}  {name}" + (f"   (+{extra} for lines over {WIDTH} characters)" if extra else ""))
    print(f"{total:6}  TOTAL of {LIMIT}: " + ("inside the limit" if total <= LIMIT else f"{total - LIMIT} over"))
    if tests:
        print(f"        {tests} test file(s) not counted")
    for name in by_hand:
        print(f"        check by hand: {name}")
    sys.exit(total > LIMIT)


if __name__ == "__main__":
    main()
