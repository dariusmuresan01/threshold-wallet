# Runs every test file of the project with the current Python and prints a summary
# The exit code is 0 only if all of them pass, and 1 otherwise

import subprocess
import sys
from pathlib import Path

# The project folder, found from this file's own path, so the runner works from any folder
ROOT = Path(__file__).resolve().parent.parent

# Every test file, in the order the project was built
TESTS = [
    "src/schnorr.py",
    "src/ecdsa.py",
    "src/nonce_reuse.py",
    "src/bedoza.py",
    "src/threshold_schnorr.py",
    "src/threshold_ecdsa.py",
    "tests/test_bip340_vectors.py",
]


if __name__ == "__main__":
    # Each file runs as a separate process, and only its exit code decides whether it passed
    results = []
    for test in TESTS:
        print(f"== {test}")
        done = subprocess.run([sys.executable, str(ROOT / test)], cwd=ROOT)
        results.append((test, done.returncode == 0))

    # The summary: one line per file, then the total
    print("-" * 30)
    passed = 0
    for test, ok in results:
        print(f"  {'OK  ' if ok else 'FAIL'}  {test}")
        if ok:
            passed += 1
    print(f"{passed}/{len(TESTS)} passed")

    sys.exit(0 if passed == len(TESTS) else 1)
