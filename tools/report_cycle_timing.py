"""Summarize Go JSON events without hiding failed or skipped tests."""

import json
import sys
from pathlib import Path


def main(path: str) -> None:
    completed = []
    started = set()
    terminal = set()
    package_pass = False
    package_elapsed = None
    for line in Path(path).open(encoding="utf-8"):
        event = json.loads(line)
        action = event.get("Action")
        name = event.get("Test")
        if name:
            if action == "run":
                started.add(name)
            elif action in ("pass", "fail", "skip"):
                terminal.add(name)
                completed.append((float(event.get("Elapsed", 0)), name, action))
        elif action in ("pass", "fail", "skip"):
            package_pass = action == "pass"
            package_elapsed = event.get("Elapsed")
    print(f"cycle package elapsed={package_elapsed}s; started={len(started)}; terminal={len(terminal)}")
    for action in ("pass", "fail", "skip"):
        print(f"{action}: {sum(row[2] == action for row in completed)}")
    print("Slowest 30 top-level tests (seconds, status, test):")
    for elapsed, name, action in sorted((r for r in completed if "/" not in r[1]), reverse=True)[:30]:
        print(f"{elapsed:8.2f} {action:5s} {name}")
    print("Slowest 20 subtests (seconds, status, test):")
    for elapsed, name, action in sorted((r for r in completed if "/" in r[1]), reverse=True)[:20]:
        print(f"{elapsed:8.2f} {action:5s} {name}")
    for name in sorted(started - terminal):
        print(f"Unfinished: {name}")
    # Go's exit status is checked separately by the workflow. Do not
    # mistake incomplete JSON output for successful package execution.
    if not package_pass or started - terminal or not started:
        raise SystemExit(1)


if __name__ == "__main__":
    main(sys.argv[1])
