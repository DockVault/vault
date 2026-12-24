"""One copy in memory of the vault's large source files, for all the tests that read them.

Many test files keep the text of app.js or api_server.py in a name of their own, for as long as the run lasts, and
every worker of the offline lane imports every test file. Python stores a text with one emoji in it at four bytes a
character, so app.js takes 6.6 MB and not the 1.7 MB it has on disk, and the copies were 450 MB in each worker.
conftest.py puts `SharedTexts` in the place of `Path.read_text`; a test file reads as before.

Only files under the root count, and only from LEAST bytes on: a kept text stays in memory, and some tests read every
file there is. A file is read again when its size or its time has changed.
"""
import os
from pathlib import Path

LEAST = 100_000


class SharedTexts:
    def __init__(self, root: Path, read_text=Path.read_text):
        self._root = os.path.join(os.path.abspath(root), "")
        self._read_text = read_text
        self._kept = {}

    def read(self, path: Path, encoding=None, errors=None, newline=None) -> str:
        name = os.path.abspath(path)
        if not name.startswith(self._root):
            return self._read_text(path, encoding, errors, newline)
        try:
            found = os.stat(name)
        except OSError:
            return self._read_text(path, encoding, errors, newline)
        if found.st_size < LEAST:
            return self._read_text(path, encoding, errors, newline)
        how, state = (name, encoding, errors, newline), (found.st_ino, found.st_size, found.st_mtime_ns)
        kept = self._kept.get(how)
        if kept is None or kept[0] != state:
            kept = self._kept[how] = (state, self._read_text(path, encoding, errors, newline))
        return kept[1]

    def install(self) -> None:
        def read_text(path, encoding=None, errors=None, newline=None):
            return self.read(path, encoding, errors, newline)
        Path.read_text = read_text
