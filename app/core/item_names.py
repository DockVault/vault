"""What a file or a folder may be called: one rule for every way a name comes in.

A name is kept as it was given, whatever it holds: ``Meeting 10:30.txt``, ``what?.txt`` and ``.profile`` are names on
Linux and macOS, so an upload on the web, in pieces or through an upload link, a write over SFTP, a new folder and a
rename all take them. A computer that has no such name of its own (Windows and the characters ``< > : " | ? * \\``)
is for the program there to deal with, as browsers and rclone do; what the vault gives out in a header is made safe
there (``_content_disposition`` in app/api/api_server.py).

Two rules would lose files. Programs that replace a file over SFTP write a temporary file first, remove the old one
and rename the new one onto its name: a name an upload took and a rename refused left the vault without the file.

Control characters are taken out, on every way in: they would break log lines and headers. What is left is refused
only when it names nothing or cannot be reached as a path does (:func:`refusal`). An upload is not asked that: a
program that sent such a name to the web's address before still can, and a person can rename the file.
"""
from typing import Optional

from app.core.security import sanitize_filename

#: The longest name a rename or a new folder takes, in characters.
MAX_LENGTH = 255


def as_given(name: Optional[str]) -> str:
    """``name`` without its control characters (line breaks, NUL and DEL among them), otherwise untouched."""
    return ''.join(c for c in (name or '') if ord(c) >= 32 and ord(c) != 127)


def refusal(name: str) -> Optional[str]:
    """Why nothing can be renamed to ``name`` (as :func:`as_given` left it), in words, or None when it can."""
    if not name.strip():
        return "A name cannot be empty."
    if name in ('.', '..'):
        return 'A name cannot be "." or "..".'
    if '/' in name:
        return 'A name cannot contain "/".'
    if len(name) > MAX_LENGTH:
        return f"A name can have at most {MAX_LENGTH} characters."
    return None


def for_a_folder(name: Optional[str]) -> str:
    """The name a new folder gets: as given. One that :func:`refusal` would turn down is made into one that works,
    as a new folder always was (sanitize_filename), rather than refused."""
    given = as_given(name)
    return given if refusal(given) is None else sanitize_filename(given)
