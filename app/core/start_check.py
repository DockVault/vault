"""Whether this image would refuse to start on the environment it is given, asked before anything is taken down.

    python -m app.core.start_check [--component API|SFTP]

dockvault.py runs it in a throwaway container of the image it is about to start (no volume, Docker's default network,
the environment Compose would give the service), before setup, start, restart or update stop or recreate the running
one: a .env the vault refuses then costs the operator nothing but the run, where the recreated container would have
refused to start and left the deployment down.

It answers the start's refusals that a .env line causes and that need no secret, with the start's own functions
(app/core/config.py: env_line_refusals, allowed_hosts_refusal, component_refusal), so the words are the start's, with
one addition: where the start says only that its settings cannot be read, the answer also names the settings it could
not read. It covers a setting that cannot be read, the audit log's recording limits, how the administration is served,
the deployment profile and the process it does not run, and ALLOWED_HOSTS. The rest needs the secrets, which this
check is not given.

Prints one JSON line: {"ok": true, "refusals": [{"code": ..., "message": ...}, ...]}, empty when the start would go
on. Exit status 0 either way: the answer is in the line.
"""
from __future__ import annotations

import argparse
import json
import sys


def refusals(component: str = "API") -> list:
    """The start's refusals for the process ``component`` on this environment, as (code, message), in the order the
    start checks them."""
    from pydantic import ValidationError

    from app.core.config import Settings, allowed_hosts_refusal, component_refusal, env_line_refusals
    try:
        candidate = Settings()
    except ValidationError as exc:
        names = sorted({str(error["loc"][0]).upper() for error in exc.errors() if error.get("loc")})
        return [("settings-invalid", "One or more runtime settings have an invalid value: " + ", ".join(names))]
    found = list(env_line_refusals(candidate))
    refused = allowed_hosts_refusal(candidate)
    if refused:
        found.append(refused)
    refused = None if found else component_refusal(component, candidate)
    if refused:
        found.append(refused)
    return found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.core.start_check")
    parser.add_argument("--component", choices=("API", "SFTP"), default="API")
    args = parser.parse_args(argv)
    found = refusals(args.component)
    print(json.dumps({"ok": True, "refusals": [{"code": code, "message": message} for code, message in found]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
