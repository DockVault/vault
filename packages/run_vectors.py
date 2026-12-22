"""Run the vault's own crypto tests, their pinned vectors among them, on the built package @dockvault/crypto.

    python packages/run_vectors.py <the package's index.js> [--quick]

The tests load the served scripts through Node; tests/js/built_package.js, put before every one of those runs, answers
with the package's modules instead. So nothing is written twice: what the web app's code is held to, the package is.
--quick runs the files that read the pinned vectors, and leaves out the rest of the crypto tests.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ("crypto_suites.js", "crypto_providers.js", "ecc_crypto.js", "zk_key_checks.js", "zk_passphrase.js")
QUICK = (
    "test_client_crypto_outputs.py", "test_crypto_compatibility_vectors.py", "test_crypto_known_answer_files.py",
    "test_crypto_providers_js.py", "test_crypto_suites_js.py", "test_direct_wrap_v2_vectors.py",
    "test_hybrid_wrap_v3_js.py",
    "test_key_update_pop_v1.py", "test_private_envelope_v1.py", "test_private_key_envelope_v2_vectors.py",
    "test_team_wrap_v2_vectors.py", "test_zk_content_v2.py", "test_zk_key_checks.py", "test_zk_key_proof_v1.py",
    "test_zk_passphrase_change.py", "test_zk_envelope_hold.py::test_the_passphrase_rule",
)
FAMILIES = ("test_*crypto*.py", "test_*wrap*.py", "test_*envelope*.py", "test_zk_*.py", "test_*vectors*.py",
            "test_*passphrase*.py", "test_*stream*.py", "test_*link_token*.py", "test_key_update*.py",
            "test_later_format_versions.py")
# What the package does not do, by design: it asks no server to decompress a point (docs/design/shared-packages.md),
# and it is never without the library with ML-KEM and SHA-3, which it holds.
NOT_IN_THE_PACKAGE = ("tests/test_client_crypto_errors_v1.py::test_a_server_status_never_becomes_a_crypto_code",
                      "tests/test_hybrid_wrap_v3_js.py::test_without_the_library_the_page_says_it_cannot_read_and_not_"
                      "that_the_wrap_is_damaged",
                      "tests/test_crypto_providers_js.py::test_only_the_hybrid_key_type_asks_for_the_library_and_a_page_"
                      "without_it_loses_nothing_else",
                      # Its suite is reserved until the server has the route, and a package cannot be told otherwise.
                      "tests/test_hybrid_wrap_v3_js.py::test_the_page_proves_that_it_holds_a_hybrid_key_and_only_for_"
                      "its_own_challenge")


def files(quick: bool) -> list:
    folder = ROOT / "tests"
    if quick:
        return [f"tests/{name}" for name in QUICK]
    found = {path for pattern in FAMILIES for path in folder.glob(pattern)}
    return sorted(f"tests/{path.name}" for path in found
                  if '"js"' in (text := path.read_text(encoding="utf-8")) or "/js/" in text)


def run(package: Path, quick: bool, python: str = sys.executable) -> int:
    if not package.is_file():
        sys.exit(f"no built package at {package}")
    with tempfile.TemporaryDirectory() as folder:
        used = Path(folder) / "used"
        preload = (ROOT / "tests" / "js" / "built_package.js").as_posix()
        env = {**os.environ, "DV_BUILT_PACKAGE": str(package.resolve()), "DV_BUILT_PACKAGE_USED": str(used),
               "NODE_OPTIONS": f'--require "{preload}"', "PYTHONUTF8": "1"}
        # An outer pytest's own settings are not for the run inside it.
        for name in ("PYTEST_ADDOPTS", "PYTEST_CURRENT_TEST"):
            env.pop(name, None)
        command = [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore", "-m", "unit and not docker",
                   *files(quick)]
        for test in NOT_IN_THE_PACKAGE:
            command += ["--deselect", test]
        code = subprocess.run(command, cwd=ROOT, env=env, timeout=1500).returncode
        answered = set(used.read_text(encoding="utf-8").split()) if used.exists() else set()
    missing = sorted(set(SCRIPTS) - answered)
    if code == 0 and missing:
        print(f"the tests passed, but none of them loaded {', '.join(missing)} from the package")
        return 1
    return code


if __name__ == "__main__":
    arguments = [a for a in sys.argv[1:] if a != "--quick"]
    if len(arguments) != 1:
        sys.exit(__doc__)
    sys.exit(run(Path(arguments[0]), "--quick" in sys.argv))
