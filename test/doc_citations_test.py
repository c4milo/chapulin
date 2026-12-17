#!/usr/bin/env python3
"""Checks tools/doc-citations.py against a small repository it builds.

Run from the repository root: python3 test/doc_citations_test.py

The repository has three commits:

    first   src/a.c with 3 lines, docs/rfcs/rfc9999.txt with 5 lines
    second  src/a.c with 5 lines, and a new file src/b.c
    side    a commit on another branch, which HEAD does not reach

HEAD is the second commit. Each case writes one Markdown file, runs the
lint and requires its exit status. A case that fails requires a part of
the line the lint prints, so a failure for the wrong reason fails the
case too. The lint reads every Markdown file, so a case removes its file
before the next case starts.
"""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINT = os.path.join(ROOT, "tools", "doc-citations.py")


def environment():
    """The environment without the caller's git variables, so a run from
    a hook reads the test repository, and with no global configuration,
    so no signer or hook of the caller runs."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
               GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid")
    return env


ENV = environment()


def git(directory, *arguments):
    return subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                           *arguments], cwd=directory, env=ENV, capture_output=True,
                          check=True, text=True).stdout.strip()


def write(directory, path, text):
    full = os.path.join(directory, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(text)


def build(directory):
    """Writes the three commits. Returns their abbreviations."""
    git(directory, "-c", "init.defaultBranch=main", "init", "-q")
    write(directory, "src/a.c", "int one;\nint two(void);\nint three;\n")
    write(directory, "docs/rfcs/rfc9999.txt", "1\n2\n3\n4\n5\n")
    git(directory, "add", "-A")
    git(directory, "commit", "-q", "-m", "first")
    first = git(directory, "rev-parse", "--short=10", "HEAD")
    git(directory, "checkout", "-q", "-b", "side")
    write(directory, "src/c.c", "int side;\n")
    git(directory, "add", "-A")
    git(directory, "commit", "-q", "-m", "side")
    side = git(directory, "rev-parse", "--short=10", "HEAD")
    git(directory, "checkout", "-q", "main")
    write(directory, "src/a.c", "int one;\nint two(void);\nint three;\nint four;\nint five;\n")
    write(directory, "src/b.c", "int bee;\n")
    git(directory, "add", "-A")
    git(directory, "commit", "-q", "-m", "second")
    second = git(directory, "rev-parse", "--short=10", "HEAD")
    return first, second, side


def run(directory):
    shown = subprocess.run([sys.executable, LINT], cwd=directory, env=ENV,
                           capture_output=True, text=True)
    return shown.returncode, shown.stdout + shown.stderr


def cases(first, second, side):
    """Each case: a name, the Markdown text, and None for a pass or a
    part of the failure line for a failure."""
    default = f"A line citation in this document that names no commit was read at commit `{second}`."
    return [
        ("a pinned range that fits", f"`src/a.c:2-3` at `{first}`.", None),
        ("a pinned range past the end", f"`src/a.c:4-5` at `{first}`.",
         "names lines 4 to 5 of src/a.c, which has 3 lines at"),
        ("a range that ends before it starts", f"`src/a.c:3-2` at `{first}`.",
         "names lines 3 to 2 of src/a.c"),
        ("line 0", f"`src/a.c:0` at `{first}`.", "names lines 0 to 0 of src/a.c"),
        ("an en dash range", f"`src/a.c:1–3` at `{first}`.", None),
        ("a bare line citation", "`src/a.c:2`.", "names no commit"),
        ("a bare line citation under a default", f"{default}\n\n`src/a.c:5`.", None),
        ("the default spans a line break", default.replace(" was read ", "\nwas read ")
         + "\n\n`src/a.c:5`.", None),
        ("a range past the end at the default", f"{default}\n\n`src/a.c:6`.",
         "names lines 6 to 6 of src/a.c, which has 5 lines at"),
        ("a pin overrides the default", f"{default}\n\n`src/a.c:5` at `{first}`.",
         "names lines 5 to 5 of src/a.c, which has 3 lines at"),
        ("two defaults", f"{default}\n\n{default}", "a second default commit"),
        ("a default HEAD does not reach", default.replace(second, side),
         "the default commit"),
        ("a continuation", f"`src/a.c:1` at `{first}` and `:3`.", None),
        ("a continuation takes the commit", f"`src/a.c:1` at `{first}` and `:4`.",
         "`:4` names lines 4 to 4 of src/a.c, which has 3 lines at"),
        ("a continuation with a pin of its own",
         f"`src/a.c:1` at `{first}` and `:5` at `{second}`.", None),
        ("a continuation after a span that cites nothing",
         f"`src/a.c:1` at `{first}`, then `int` and `:4`.",
         "`:4` names lines 4 to 4 of src/a.c, which has 3 lines at"),
        ("a continuation with no citation before it", "`:3` alone.",
         "continues no line citation"),
        ("a continuation in the next paragraph", f"`src/a.c:1` at `{first}`.\n\n`:2`.",
         "continues no line citation"),
        ("a continuation in the next table row",
         f"| a | b |\n|---|---|\n| `src/a.c:1` at `{first}` | x |\n| `:2` | y |",
         "continues no line citation"),
        ("a continuation in the same table row",
         f"| a | b |\n|---|---|\n| `src/a.c:1` at `{first}` | `:2` |", None),
        ("a continuation in the next list item", f"- `src/a.c:1` at `{first}`\n- `:2`",
         "continues no line citation"),
        ("a continuation after a failed citation", f"`src/z.c:1` at `{first}` and `:2`.",
         "1 failure in 2 citations"),
        ("a name the file holds", "`src/a.c:two`.", None),
        ("a name the file does not hold", "`src/a.c:six`.",
         "names six, which src/a.c does not hold in the working tree"),
        ("a part of a word", "`src/a.c:thre`.", "names thre, which src/a.c does not hold"),
        ("a name at a pin", f"`src/a.c:four` at `{first}`.",
         "names four, which src/a.c does not hold at"),
        ("a name in a file the working tree lacks", "`src/c.c:side`.",
         "names src/c.c, which does not exist in the working tree"),
        ("a file missing at the pin", f"`src/b.c:1` at `{first}`.",
         "names src/b.c, which does not exist at"),
        ("a pin no commit has", "`src/a.c:1` at `deadbee`.",
         "`deadbee` names no commit that HEAD reaches"),
        ("a pin HEAD does not reach", f"`src/c.c:1` at `{side}`.",
         f"`{side}` names no commit that HEAD reaches"),
        ("a pin after a line break", f"`src/a.c:3`\nat `{first}`.", None),
        ("a pin after a line break, past the end", f"`src/a.c:4`\nat `{first}`.",
         "names lines 4 to 4 of src/a.c, which has 3 lines at"),
        ("an RFC that fits", "`rfc9999.txt:5` and `docs/rfcs/rfc9999.txt:1-2`.", None),
        ("an RFC past the end", "`rfc9999.txt:6`.",
         "names lines 6 to 6 of docs/rfcs/rfc9999.txt, which has 5 lines"),
        ("an RFC outside a code span", "RFC text at rfc9999.txt:2-3 says so.", None),
        ("an RFC outside a code span, past the end", "See rfc9999.txt:7 for it.",
         "names lines 7 to 7 of docs/rfcs/rfc9999.txt"),
        ("a citation outside a code span", "See src/a.c:2 for it.",
         "sits outside a code span"),
        ("a fenced block", f"```\nsrc/a.c:99\n`src/a.c:99`\n```\n\n`src/a.c:1` at `{first}`.",
         None),
        ("a tilde fence", "~~~\nsrc/a.c:99\n~~~", None),
        ("a span that holds more than a citation", '`X="src/a.c:99"`.', None),
        ("a word with a colon and a number", "`saltlen:32` and `rsa_pss_saltlen:32`.", None),
    ]


def main():
    failed = 0
    with tempfile.TemporaryDirectory() as directory:
        first, second, side = build(directory)
        document = os.path.join(directory, "docs", "case.md")
        all_cases = cases(first, second, side)
        for name, text, expected in all_cases:
            write(directory, "docs/case.md", text + "\n")
            status, output = run(directory)
            os.remove(document)
            if expected is None and status != 0:
                failed += 1
                print(f"doc_citations_test: {name}: the lint failed:\n{output}")
            elif expected is not None and (status == 0 or expected not in output):
                failed += 1
                print(f"doc_citations_test: {name}: wanted a failure with"
                      f" {expected!r}, got status {status}:\n{output}")
        shallow = os.path.join(directory, "shallow")
        git(directory, "clone", "-q", "--depth", "1", f"file://{directory}", shallow)
        status, output = run(shallow)
        if status == 0 or "shallow clone" not in output:
            failed += 1
            print(f"doc_citations_test: a shallow clone: wanted a failure, got:\n{output}")
    total = len(all_cases) + 1
    if failed:
        print(f"doc_citations_test: {failed} of {total} cases failed")
        return 1
    print(f"doc_citations_test: {total} cases pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
