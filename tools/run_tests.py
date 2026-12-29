"""The default test suite in six processes at once: uv run python tools/run_tests.py

Each test file runs in one process, so nothing is shared. A new file goes to the last group.
"""

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parents[1]
GROUPS = [["test_audit.py"], ["test_gateway.py"], ["test_controls.py", "test_policy.py"],
          ["test_flow.py"], ["test_approval.py"]]


def main() -> int:
    start = time.monotonic()
    named = {name for group in GROUPS for name in group}
    rest = sorted(path.name for path in (ROOT / "tests").glob("test_*.py") if path.name not in named)
    running = [subprocess.Popen([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                 *(f"tests/{name}" for name in group)], cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
               for group in [*GROUPS, rest]]
    failed = False
    for process in running:
        output = process.communicate()[0]
        failed |= process.returncode != 0
        print(output if process.returncode else output.strip().splitlines()[-1])
    print(f"{'FAILED' if failed else 'passed'} in {time.monotonic() - start:.0f} s")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
