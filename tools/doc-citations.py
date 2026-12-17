#!/usr/bin/env python3
"""make lint-doc-citations: every code citation in a Markdown file names
code that exists where it says.

Run from the repository root: python3 tools/doc-citations.py

A citation is a code span that holds one of these forms and nothing else:

    path:N  path:N-M   a line citation. It names the lines of path, from
                       the repository root, at a commit. The commit comes
                       from the words "at `<commit>`" after the span, or
                       from the document's default (below).
    :N  :N-M           a continuation. It takes the file and the commit of
                       the line citation before it in the same paragraph,
                       table row, list item or heading.
    path:name          a name citation. The name occurs in path as a whole
                       word: a function, a type, a constant, a variable or
                       a make target. It names the file in the working
                       tree, or at a commit when "at `<commit>`" follows.

A document gives a default commit to its line citations in one sentence:
"A line citation in this document that names no commit was read at commit
`<commit>`." A line citation with no commit and no default fails, because
a line number with no commit names no fixed text.

A line citation of a vendored RFC (rfcNNNN.txt or docs/rfcs/rfcNNNN.txt)
needs no commit, because lint-rfcs holds those bytes to SHA256SUMS. The
lint reads RFC line citations outside code spans too.

The checks:

- The commit is one that HEAD reaches, and its abbreviation is unique.
- The file exists at that commit, or in the working tree for a name.
- The range starts at line 1 or later, does not end before it starts,
  and ends at or before the last line of the file.
- The name occurs in the file.
- A continuation has a line citation before it.
- A path:N outside a code span fails unless it cites an RFC, because the
  lint cannot tell its commit.

The lint skips fenced code blocks: they quote code or a program's output
as it was, and a path:N there is part of the quote. A code span that
holds more than a citation, such as BRANCH_CEILING="mycore/ct.c:2", is
no citation.

A shallow clone holds part of the history, so the lint cannot tell a
missing commit from one that was not fetched, and it fails at once.
docs/decisions.md 341 records why a line citation carries a commit.
"""

import re
import subprocess
import sys

TAG = "lint-doc-citations"

# A path names a file from the root. is_path() asks for a directory, an
# extension that starts with a letter, or the Makefile, so a word with a
# colon and a number, such as rsa_pss_saltlen:32, is no path.
PATH = r"(?:[\w.+-]+/)*[\w.+-]+"
LINE = re.compile(rf"^(?P<path>{PATH})?:(?P<a>\d+)(?:[-–](?P<b>\d+))?$")
NAME = re.compile(rf"^(?P<path>{PATH}):(?P<name>[A-Za-z_]\w*(?:[.-][A-Za-z_]\w*)*)$")
PIN = re.compile(r"\s+at\s+`(?P<commit>[0-9a-f]{7,40})`")
SPAN = re.compile(r"(?<!`)(?P<ticks>`+)(?P<text>.+?)(?<!`)(?P=ticks)(?!`)", re.S)
RFC = re.compile(r"^(?:docs/rfcs/)?(?P<name>rfc\d+\.txt)$")
PLAIN = re.compile(rf"(?<![\w./`:-])(?P<path>{PATH}):(?P<a>\d+)"
                   r"(?:[-–](?P<b>\d+))?(?![\w.:])")
DEFAULT = re.compile(r"A line citation in this document that names no commit"
                     r" was read at commit `(?P<commit>[0-9a-f]{7,40})`")
# The commit of a line citation that failed. A continuation after it
# fails with it, and the lint prints one failure, not one for each.
FAILED = "failed"
FENCE = re.compile(r"^ {0,3}(?P<fence>`{3,}|~{3,})")
BLOCK_START = re.compile(r"^\s*(?:#|\||[-*+] |\d+[.)] )")


def is_path(path):
    base = path.rsplit("/", 1)[-1]
    return ("/" in path or base == "Makefile"
            or re.search(r"\.[A-Za-z][\w-]*$", base) is not None)


def git(*arguments):
    return subprocess.run(["git", *arguments], capture_output=True,
                          check=True).stdout.decode("utf-8", errors="replace")


class Tree:
    """Reads files at a commit or in the working tree, and resolves an
    abbreviated commit to one that HEAD reaches."""

    def __init__(self):
        self.reached = git("rev-list", "HEAD").split()
        listed = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
        self.listed = set(listed.split("\0"))
        self.files = {}

    def commit(self, abbreviation):
        """The full commit and None, or None and why it fails."""
        found = [c for c in self.reached if c.startswith(abbreviation)]
        if len(found) == 1:
            return found[0], None
        if found:
            return None, f"`{abbreviation}` names more than one commit"
        return None, f"`{abbreviation}` names no commit that HEAD reaches"

    def read(self, commit, path):
        """The text of path at commit, or in the working tree when commit
        is None. None when the file does not exist there."""
        key = (commit, path)
        if key not in self.files:
            self.files[key] = self.load(commit, path)
        return self.files[key]

    def load(self, commit, path):
        if commit is None:
            if path not in self.listed:
                return None
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        shown = subprocess.run(["git", "cat-file", "blob", f"{commit}:{path}"],
                               capture_output=True)
        if shown.returncode != 0:
            return None
        return shown.stdout.decode("utf-8", errors="replace")


def line_count(text):
    return text.count("\n") + (1 if text and not text.endswith("\n") else 0)


def where(commit):
    return f"at {commit[:8]}" if commit else "in the working tree"


def blocks(text):
    """Yields each paragraph, table row, list item and heading outside a
    fenced code block, as (number of its first line, its lines)."""
    fence = None
    current, start = [], 0
    for number, line in enumerate(text.split("\n"), 1):
        opened = FENCE.match(line)
        if fence is not None:
            if opened and opened.group("fence")[0] == fence[0] \
                    and len(opened.group("fence")) >= len(fence):
                fence = None
            continue
        if opened or not line.strip() or BLOCK_START.match(line):
            if current:
                yield start, current
            current = []
            if opened:
                fence = opened.group("fence")
            if opened or not line.strip():
                continue
        if not current:
            start = number
        current.append(line)
    if current:
        yield start, current


class Document:
    """One Markdown file and the failures found in it."""

    def __init__(self, name, text, tree):
        self.name, self.text, self.tree = name, text, tree
        self.failures = []
        self.count = 0
        self.default = None

    def fail(self, number, span, why):
        self.failures.append(f"{self.name}:{number}: `{span}` {why}")

    def find_default(self):
        found = []
        for start, lines in blocks(self.text):
            prose = " ".join(" ".join(lines).split())
            found += [(start, m.group("commit")) for m in DEFAULT.finditer(prose)]
        for start, _ in found[1:]:
            self.failures.append(f"{self.name}:{start}: a second default commit;"
                                 " a document gives one")
        if found:
            self.default, error = self.tree.commit(found[0][1])
            if error:
                self.failures.append(f"{self.name}:{found[0][0]}: the default commit {error}")

    def check(self):
        self.find_default()
        for start, lines in blocks(self.text):
            self.check_block(start, "\n".join(lines))
        return self.failures

    def check_block(self, start, block):
        previous = None
        end = 0
        for m in SPAN.finditer(block):
            if m.start() < end:
                continue
            end = m.end()
            number = start + block.count("\n", 0, m.start())
            pin = PIN.match(block, m.end())
            if pin:
                end = pin.end()
            commit = pin.group("commit") if pin else None
            previous = self.check_span(number, m.group("text").strip(), commit, previous)
        self.check_plain(start, SPAN.sub(lambda m: " " * len(m.group(0)), block))

    def check_span(self, number, span, commit, previous):
        """Checks one code span. Returns the (path, commit) that a
        continuation after it takes."""
        line = LINE.match(span)
        if line and (line.group("path") is None or is_path(line.group("path"))):
            self.count += 1
            return self.check_line(number, span, line, commit, previous)
        name = NAME.match(span)
        if name and is_path(name.group("path")):
            self.count += 1
            self.check_name(number, span, name, commit)
        return previous

    def resolve(self, number, span, path, commit, previous):
        """The (path, full commit) that a line citation names, or None
        after a failure. The commit is None for an RFC."""
        if path is None:
            if previous is None:
                self.fail(number, span, "continues no line citation; name its file in it")
                return None
            path = previous[0]
            if commit is None:
                return previous
        rfc = RFC.match(path)
        if rfc:
            return f"docs/rfcs/{rfc.group('name')}", None
        if commit is None:
            if self.default is None:
                self.fail(number, span, "names no commit; add \"at `<commit>`\""
                          " after it, or cite a name, as `path:function`")
                return None
            return path, self.default
        full, error = self.tree.commit(commit)
        if error:
            self.fail(number, span, error)
            return None
        return path, full

    def check_line(self, number, span, line, commit, previous):
        cited = self.resolve(number, span, line.group("path"), commit, previous)
        if cited is None:
            return (line.group("path"), FAILED) if line.group("path") else previous
        path, full = cited
        if full == FAILED:
            return cited
        text = self.tree.read(full, path)
        if text is None:
            self.fail(number, span, f"names {path}, which does not exist {where(full)}")
            return path, FAILED
        a = int(line.group("a"))
        b = int(line.group("b") or a)
        last = line_count(text)
        if a < 1 or b < a or b > last:
            self.fail(number, span, f"names lines {a} to {b} of {path},"
                      f" which has {last} lines {where(full)}")
        return cited

    def check_name(self, number, span, name, commit):
        full = None
        if commit is not None:
            full, error = self.tree.commit(commit)
            if error:
                self.fail(number, span, error)
                return
        path = name.group("path")
        text = self.tree.read(full, path)
        if text is None:
            self.fail(number, span, f"names {path}, which does not exist {where(full)}")
            return
        word = re.escape(name.group("name"))
        if not re.search(rf"(?<![\w-]){word}(?!\w|-\w)", text):
            self.fail(number, span, f"names {name.group('name')}, which {path}"
                      f" does not hold {where(full)}")

    def check_plain(self, start, plain):
        """Checks the text outside code spans: an RFC line citation, and
        any other path:N, which fails."""
        for m in PLAIN.finditer(plain):
            number = start + plain.count("\n", 0, m.start())
            span = m.group(0)
            if RFC.match(m.group("path")):
                self.count += 1
                self.check_line(number, span, m, None, None)
            elif is_path(m.group("path")):
                self.fail(number, span, "sits outside a code span, so it names no"
                          " commit; write it as a code span and pin it, cite a name,"
                          " or quote it in a fenced block")


def plural(count, word):
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def documents():
    listed = git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.md")
    return sorted(name for name in listed.split("\0") if name)


def main():
    if git("rev-parse", "--is-shallow-repository").strip() == "true":
        print(f"{TAG}: a shallow clone holds part of the history, so no commit"
              " a citation names can be checked; fetch the whole history")
        return 1
    tree = Tree()
    failures, count = [], 0
    for name in documents():
        with open(name, encoding="utf-8", errors="replace") as f:
            document = Document(name, f.read(), tree)
        failures += document.check()
        count += document.count
    for failure in failures:
        print(f"{TAG}: {failure}")
    if failures:
        print(f"{TAG}: {plural(len(failures), 'failure')} in {plural(count, 'citation')}")
        return 1
    print(f"{TAG}: {plural(count, 'citation')} checked; each names code that"
          " exists where it says")
    return 0


if __name__ == "__main__":
    sys.exit(main())
