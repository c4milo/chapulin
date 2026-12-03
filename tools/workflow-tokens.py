#!/usr/bin/env python3
"""Check which workflow jobs hold a write token and what those jobs run.

Two failures, both silent without this check.

The first is a job whose token can write and that also runs a package
manager. A package that pip, npm or another installer fetches runs with
the job's token in reach, so a substituted package on an index could push
to the repository. The coverage job once held contents: write to push the
badge and installed gcovr from PyPI in the same job. Now the coverage job
keeps the read-only token, and the coverage-badge job pushes from the
coverage job's artifact and installs nothing. A job counts as writing when
its own permissions block, or the workflow's when the job has none, grants
write on any scope, or names write-all. An install is a pip, npm, npx,
yarn, pnpm, gem, cargo, go, apt, apt-get or brew command that installs or
runs a package, in a run block or a comment-free line of the job.

The second is an auto-merge that takes an update this repository did not
ask for. Dependabot opens security updates for every manifest it finds,
whether or not .github/dependabot.yml names it: the pip requirements in
.semgrep/ and tools/ among them. dependabot-automerge.yml enables
auto-merge only for an ecosystem and a directory in the `case` of its
allowlist, and this check requires that list to equal what
.github/dependabot.yml names, in fetch-metadata's spelling. An entry in
either place and not in the other fails.

Run through `make lint-workflow-tokens`. `--self-test` runs the check over
built-in cases that must fail and must pass.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"
AUTOMERGE = WORKFLOWS / "dependabot-automerge.yml"

# dependabot.yml's package-ecosystem values, as fetch-metadata reports them.
ECOSYSTEM_NAMES = {
    "github-actions": "github_actions",
    "npm": "npm_and_yarn",
    "pip": "pip",
    "bundler": "bundler",
    "cargo": "cargo",
    "gomod": "go_modules",
    "docker": "docker",
}

INSTALL = re.compile(
    r"\b(?:pip3?\s+install|python3?\s+-m\s+pip\b|npm\s+(?:ci|install|i|exec)\b|npx\b"
    r"|yarn\b|pnpm\b|gem\s+install|cargo\s+(?:install|build|run)\b|go\s+(?:install|run|build)\b"
    r"|apt(?:-get)?\s+install|brew\s+install|uv\s+(?:pip|tool|run)\b|pipx\b)"
)


def split_jobs(text):
    """Yield (name, first_line_index, body) for each job under `jobs:`."""
    lines = text.split("\n")
    start = next((i for i, l in enumerate(lines) if re.match(r"^jobs:\s*(#.*)?$", l)), None)
    if start is None:
        return
    heads = []
    end_of_jobs = len(lines)
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line.strip() and not line.startswith(" ") and not line.startswith("#"):
            end_of_jobs = i
            break
        if re.match(r"^  [^\s#].*:", line):
            heads.append((i, line.strip().split(":", 1)[0].strip("\"'")))
    for n, (i, name) in enumerate(heads):
        end = heads[n + 1][0] if n + 1 < len(heads) else end_of_jobs
        yield name, i, "\n".join(lines[i:end])


def permissions_block(lines, indent):
    """The permission values of the `permissions:` key at `indent`, or None."""
    for i, line in enumerate(lines):
        match = re.match(r"^( *)permissions:\s*(.*?)\s*(#.*)?$", line)
        if not match or len(match.group(1)) != indent:
            continue
        if match.group(2):
            return [match.group(2)]
        values = []
        for inner in lines[i + 1 :]:
            if inner.strip() and len(inner) - len(inner.lstrip()) <= indent:
                break
            entry = re.match(r"^\s+[\w-]+:\s*([\w-]+)", inner)
            if entry:
                values.append(entry.group(1))
        return values
    return None


def top_level_permissions(text):
    lines = text.split("\n")
    end = next((i for i, l in enumerate(lines) if re.match(r"^jobs:", l)), len(lines))
    return permissions_block(lines[:end], 0)


def writes(values):
    return values is not None and any(v in ("write", "write-all") for v in values)


def check_tokens(name, text, problems):
    workflow_permissions = top_level_permissions(text)
    for job, head, body in split_jobs(text):
        job_permissions = permissions_block(body.split("\n"), 4)
        effective = job_permissions if job_permissions is not None else workflow_permissions
        if not writes(effective):
            continue
        for offset, line in enumerate(body.split("\n")):
            code = line.split("#", 1)[0]
            if INSTALL.search(code):
                problems.append(
                    f"{name}:{head + offset + 1}: job {job} holds a write token and runs "
                    f"a package installer; move the write to a job that installs nothing"
                )


def dependabot_entries(text):
    """The set of (ecosystem, directory) pairs .github/dependabot.yml names."""
    entries = set()
    ecosystem = None
    for line in text.split("\n"):
        code = line.split("#", 1)[0].rstrip()
        match = re.match(r"^\s*-\s*package-ecosystem:\s*(\S+)", code)
        if match:
            ecosystem = ECOSYSTEM_NAMES.get(match.group(1), match.group(1))
            continue
        match = re.match(r"^\s*directory:\s*\"?([^\"]+)\"?\s*$", code)
        if match and ecosystem:
            entries.add((ecosystem, match.group(1)))
            continue
        match = re.match(r"^\s*directories:\s*\[(.*)\]\s*$", code)
        if match and ecosystem:
            for directory in re.findall(r"\"([^\"]+)\"", match.group(1)):
                entries.add((ecosystem, directory))
    return entries


def allowlist_entries(text):
    """The set of (ecosystem, directory) pairs the auto-merge `case` admits.

    A pattern "eco:/dir/"* stands for dependabot.yml's "/dir/*".
    """
    entries = set()
    match = re.search(r'case "\$ECOSYSTEM:\$DIRECTORY" in\n(.*?)\n\s*\*\)', text, re.S)
    if not match:
        return None
    for line in match.group(1).split("\n"):
        for pattern in re.findall(r'"([a-z_]+):([^"]*)"(\*?)', line.split(")", 1)[0]):
            ecosystem, directory, star = pattern
            entries.add((ecosystem, directory + star))
    return entries


MERGE_COMMAND = re.compile(r"^\s*gh pr merge\b", re.M)


def check_allowlist(dependabot, automerge, problems):
    merge = MERGE_COMMAND.search(automerge)
    if merge is None:
        return
    wanted = dependabot_entries(dependabot)
    admitted = allowlist_entries(automerge)
    if admitted is None:
        problems.append(
            f"{AUTOMERGE.name}: enables auto-merge with no "
            f'case "$ECOSYSTEM:$DIRECTORY" allowlist of dependabot.yml\'s entries'
        )
        return
    for ecosystem, directory in sorted(admitted - wanted):
        problems.append(
            f"{AUTOMERGE.name}: the allowlist admits {ecosystem} in {directory}, which "
            f".github/dependabot.yml does not name"
        )
    for ecosystem, directory in sorted(wanted - admitted):
        problems.append(
            f"{AUTOMERGE.name}: .github/dependabot.yml names {ecosystem} in {directory}, "
            f"which the allowlist does not admit"
        )
    merge_at = merge.start()
    if automerge.rfind("esac", 0, merge_at) < automerge.rfind("case \"$ECOSYSTEM", 0, merge_at):
        problems.append(f"{AUTOMERGE.name}: gh pr merge runs before the allowlist's esac")
    if automerge.rfind("case \"$ECOSYSTEM", 0, merge_at) < 0:
        problems.append(f"{AUTOMERGE.name}: gh pr merge runs with no allowlist before it")


def check_tree():
    problems = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        check_tokens(path.name, path.read_text(), problems)
    check_allowlist(DEPENDABOT.read_text(), AUTOMERGE.read_text(), problems)
    return problems


SELF_TEST_WRITER = """permissions:
  contents: read
jobs:
  build:
    runs-on: x
    permissions:
      contents: write
    steps:
      - run: pip install --require-hashes -r r.txt
"""

SELF_TEST_TOP_WRITER = """permissions:
  contents: write
jobs:
  build:
    steps:
      - run: npm ci
"""

SELF_TEST_READER = """permissions:
  contents: read
jobs:
  build:
    steps:
      - run: pip install gcovr
  badge:
    permissions:
      contents: write
    steps:
      - run: python3 -I tools/coverage-badge.py x # no pip install here
"""

SELF_TEST_DEPENDABOT = """updates:
  - package-ecosystem: github-actions
    directories: ["/", "/.github/actions/*"]
  - package-ecosystem: npm
    directory: "/tools"
"""

SELF_TEST_AUTOMERGE = """        run: |
          case "$ECOSYSTEM:$DIRECTORY" in
            "github_actions:/" | "github_actions:/.github/actions/"*) ;;
            "npm_and_yarn:/tools") ;;
            *)
              exit 0
              ;;
          esac
          gh pr merge --auto --squash "$PR_URL"
"""


def self_test():
    cases = [
        ("writer installs", lambda p: check_tokens("w", SELF_TEST_WRITER, p), True),
        ("workflow write", lambda p: check_tokens("t", SELF_TEST_TOP_WRITER, p), True),
        ("reader installs", lambda p: check_tokens("r", SELF_TEST_READER, p), False),
        (
            "allowlist matches",
            lambda p: check_allowlist(SELF_TEST_DEPENDABOT, SELF_TEST_AUTOMERGE, p),
            False,
        ),
        (
            "no allowlist",
            lambda p: check_allowlist(
                SELF_TEST_DEPENDABOT, '        run: |\n          gh pr merge --auto "$PR_URL"\n', p
            ),
            True,
        ),
        (
            "allowlist admits pip",
            lambda p: check_allowlist(
                SELF_TEST_DEPENDABOT,
                SELF_TEST_AUTOMERGE.replace('"npm_and_yarn:/tools") ;;', '"npm_and_yarn:/tools" | "pip:/.semgrep") ;;'),
                p,
            ),
            True,
        ),
        (
            "allowlist misses npm",
            lambda p: check_allowlist(
                SELF_TEST_DEPENDABOT,
                SELF_TEST_AUTOMERGE.replace('            "npm_and_yarn:/tools") ;;\n', ""),
                p,
            ),
            True,
        ),
        (
            "merge before the case",
            lambda p: check_allowlist(
                SELF_TEST_DEPENDABOT,
                '          gh pr merge --auto "$PR_URL"\n' + SELF_TEST_AUTOMERGE.replace("gh pr merge", "true"),
                p,
            ),
            True,
        ),
    ]
    failed = 0
    for name, run, must_fail in cases:
        problems = []
        run(problems)
        if bool(problems) != must_fail:
            failed += 1
            print(f"workflow-tokens self-test: {name}: expected "
                  f"{'a finding' if must_fail else 'none'}, got {problems}")
    return failed


def main():
    if self_test():
        return 1
    if "--self-test" in sys.argv:
        print("workflow-tokens: self-test passed")
        return 0
    problems = check_tree()
    for problem in problems:
        print(f"lint-workflow-tokens: {problem}")
    if problems:
        return 1
    print("lint-workflow-tokens: no job that can write installs a package, and the "
          "auto-merge allowlist equals .github/dependabot.yml")
    return 0


if __name__ == "__main__":
    sys.exit(main())
