#!/usr/bin/env python3
"""Checks that test/violations.py stops a run at its time limit.

Run from the repository root: python3 test/violations_test.py

On nightly run 49925766100 one edit ran without end. Its part reached
the job's 150-minute limit, and the job named no violation
(docs/decisions.md 340). This test runs violations in a scratch tree,
with the limit at LIMIT_SECONDS. Their catch target is a shell script that
reads one word of the edited file. To hang, it starts a child that
sleeps and waits for it, so a stop must reach a process that the target
started.

- An edit that hangs reports ERROR with its name and the limit, and the
  runner restores the edited file.
- A baseline that hangs reports ERROR.
- An edit that fails inside the limit stays caught.
- No process that a stopped target started outlives the stop.
- After a stop, the runner removes the containers that mount the tree,
  through a docker on PATH that records its arguments.
- A proof-backed run gets prove-one.sh's own clock and ten minutes more.
"""

import os
import re
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "test"))
import violations  # noqa: E402

TARGET = """\
#!/bin/sh
# The scratch catch target. It reads the word after "edit = " in
# subject.txt: pass exits 0, fail exits 1, and hang starts a child that
# sleeps, writes its pid to sleeper.pid and waits for it.
case "$(sed -n 's/^edit = //p' subject.txt)" in
pass) exit 0 ;;
fail) echo "target: the edit fails" >&2; exit 1 ;;
hang)
    echo "target: the run hangs" >&2
    sleep 300 &
    echo $! > sleeper.pid
    wait
    ;;
esac
"""

# A docker that records its arguments and lists one container.
DOCKER = """\
#!/bin/sh
echo "$*" >> "{log}"
if [ "$1" = ps ]; then echo c0ffee; fi
"""

VIOLATION = """\
invariant: INV-0
file: subject.txt
catches: test/target.sh
reason: {reason}
--- old
{old}
--- new
{new}
"""

# The limit of each run here. It holds the wait of up to one second
# before each run (date_after_every_build), so one second can leave the
# target no time.
LIMIT_SECONDS = 3

# Each case: its name, the subject before the run, the violation's old
# and new text, the outcome and the text its report holds.
CASES = [
    ("edit-hangs", "edit = pass\n", "edit = pass", "edit = hang", "error",
     "test/target.sh ran past the limit of 3 s on the edited source"),
    ("baseline-hangs", "edit = hang\nmode = a\n", "mode = a", "mode = b", "error",
     "test/target.sh ran past the limit of 3 s on unedited source"),
    ("edit-fails", "edit = pass\n", "edit = pass", "edit = fail", "caught",
     "caught   edit-fails [INV-0] by test/target.sh"),
]


def write_tree(tmp):
    (tmp / "test" / "violations").mkdir(parents=True)
    target = tmp / "test" / "target.sh"
    target.write_text(TARGET)
    target.chmod(0o755)
    for name, _, old, new, _, _ in CASES:
        (tmp / "test" / "violations" / f"{name}.violation").write_text(
            VIOLATION.format(reason=name, old=old, new=new))
    (tmp / "bin").mkdir()
    docker = tmp / "bin" / "docker"
    docker.write_text(DOCKER.format(log=tmp / "docker.log"))
    docker.chmod(0o755)


def process_gone(pid):
    """Whether no process with this pid is left after a few seconds."""
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError):
            return True
        time.sleep(0.1)
    return False


def case_failures(tmp, case, env):
    name, subject, _, _, expected, text = case
    failures = []
    (tmp / "subject.txt").write_text(subject)
    (tmp / "sleeper.pid").unlink(missing_ok=True)
    (tmp / "docker.log").unlink(missing_ok=True)
    began = time.monotonic()
    outcome, report = violations.run(name, root=tmp, env=env)
    seconds = time.monotonic() - began
    if outcome != expected:
        failures.append(f"{name} gave {outcome}, not {expected}:\n{report}")
    if text not in report:
        failures.append(f"{name}'s report does not say {text!r}:\n{report}")
    if (tmp / "subject.txt").read_text() != subject:
        failures.append(f"{name} did not restore subject.txt")
    if seconds > 60:
        failures.append(f"{name} took {seconds:.0f} s, past the stop and its grace")
    docker_log = tmp / "docker.log"
    calls = docker_log.read_text().splitlines() if docker_log.exists() else []
    if expected == "error":
        if "target: the run hangs" not in report:
            failures.append(f"{name}'s report does not quote the target's last line")
        pid = int((tmp / "sleeper.pid").read_text())
        if not process_gone(pid):
            failures.append(f"{name} did not stop the target's child {pid}")
        if calls != [f"ps -q --filter volume={tmp}", "rm -f c0ffee"]:
            failures.append(f"{name} called docker as {calls}, not to remove the "
                            f"containers that mount the tree")
    elif calls:
        failures.append(f"{name} called docker with no stop: {calls}")
    return failures


def limit_failures():
    failures = []
    if violations.run_limit("unit", {}) != violations.RUN_LIMIT_SECONDS:
        failures.append("a binary target does not get RUN_LIMIT_SECONDS")
    proof = "proof/prove-one.sh x25519_tail"
    margin = violations.PROOF_LIMIT_MARGIN_SECONDS
    if violations.run_limit(proof, {"PROVE_WALL_SECONDS": "120"}) != 120 + margin:
        failures.append("a proof-backed run does not get PROVE_WALL_SECONDS and the margin")
    if violations.run_limit(proof, {}) != violations.PROVE_WALL_SECONDS_DEFAULT + margin:
        failures.append("a proof-backed run does not get prove-one.sh's default and the margin")
    script = (ROOT / "proof" / "prove-one.sh").read_text()
    match = re.search(r'"\$\{PROVE_WALL_SECONDS:-([0-9]+)\}"', script)
    if not match or int(match.group(1)) != violations.PROVE_WALL_SECONDS_DEFAULT:
        failures.append("PROVE_WALL_SECONDS_DEFAULT is not proof/prove-one.sh's default")
    return failures


def main():
    failures = limit_failures()
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory).resolve()
        write_tree(tmp)
        violations.VIOLATIONS = tmp / "test" / "violations"
        violations.RUN_LIMIT_SECONDS = LIMIT_SECONDS
        env = dict(os.environ, PATH=f"{tmp / 'bin'}{os.pathsep}{os.environ['PATH']}")
        for case in CASES:
            failures += case_failures(tmp, case, env)
    for failure in failures:
        print(f"violations_test: {failure}")
    if failures:
        return 1
    print("violations_test: a run past its limit reports ERROR, and its stop ends "
          "every process and container it started")
    return 0


if __name__ == "__main__":
    sys.exit(main())
