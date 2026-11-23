# Run every test file of the project with the current Python and print a summary;
# exit code 0 only if all of them pass

import subprocess
import sys

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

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
    results = []
    for test in TESTS:
        print(f"== {test}")
        done = subprocess.run([sys.executable, str(ROOT / test)], cwd=ROOT)
        results.append((test, done.returncode == 0))
    print("-" * 30)
    passed = 0
    for test, ok in results:
        print(f"  {'OK  ' if ok else 'FAIL'}  {test}")
        if ok:
            passed += 1
    print(f"{passed}/{len(TESTS)} passed")
    sys.exit(0 if passed == len(TESTS) else 1)