"""The browsers a test needs beside Chromium, which every machine that runs the browser tests has."""
from pathlib import Path

import pytest


def needs(playwright, *engines: str):
    """Skips the test where one of ``engines`` is not installed, and for nothing else: a browser that is there and does
    not start is an error. Which GitHub job has the browser, and that the test runs there:
    tests/test_browser_engines_contract.py."""
    for engine in engines:
        if engine != "chromium" and not Path(getattr(playwright, engine).executable_path).exists():
            pytest.skip(f"{engine.capitalize()} is not installed for Playwright on this machine")
