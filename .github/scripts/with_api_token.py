#!/usr/bin/env python3
"""Run a Python program with its requests to GitHub's API signed by the job's token.

    GH_API_TOKEN=... python3 .github/scripts/with_api_token.py dockvault.py setup ...

dockvault.py reads the list of releases without a token, as it does on an operator's machine. On a hosted runner that
read shares its address, and so GitHub's hourly limit for requests without a token, with everybody else's jobs. This
adds the token to the program's own request and changes nothing else about it, so what is tested is the tool as it
ships.

The token goes to https://api.github.com alone, also when an answer sends the request elsewhere, and it is taken out of
the environment before the program starts, so nothing the program starts has it. Without one the program runs as it is.
"""
from __future__ import annotations

import os
import runpy
import sys
import urllib.request

HOST = "api.github.com"


class SignForTheApi(urllib.request.BaseHandler):
    """Adds the token to a request to the API. ``https_request`` runs for each request, a redirected one too, and an
    unredirected header is not copied onto the next."""

    def __init__(self, token: str):
        self._token = token

    def https_request(self, request):
        if request.host == HOST and not request.has_header("Authorization"):
            request.add_unredirected_header("Authorization", f"Bearer {self._token}")
        return request


def main(argv: list[str]) -> None:
    if not argv:
        sys.exit("usage: with_api_token.py PROGRAM [ARGUMENT ...]")
    token = os.environ.pop("GH_API_TOKEN", "").strip()
    if token:
        urllib.request.install_opener(urllib.request.build_opener(SignForTheApi(token)))
    # As `python3 PROGRAM` starts it: its own arguments, its full path, and its folder first to import from.
    program = os.path.abspath(argv[0])
    sys.argv = list(argv)
    sys.path[0] = os.path.dirname(program)
    runpy.run_path(program, run_name="__main__")


if __name__ == "__main__":
    main(sys.argv[1:])
