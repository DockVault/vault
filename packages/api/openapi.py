"""Write the vault's API as OpenAPI JSON, read from the app itself: what packages/api/build.mjs makes the types from.

    python packages/api/openapi.py <file>

It imports the app, so it needs the vault's requirements installed, and no database. Nothing is kept in the repository:
the routes are the one description of the API, and the document is made from them for each build. The framework does not
see the headers a route reads by itself: headers.py finds them in the app's source and adds them.
"""
import base64
import json
import logging
import os
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# The document of an ordinary deployment, whatever this process was started with: every route at one address.
FIXED = {"ENVIRONMENT": "production", "ADMIN_SURFACE": "combined", "DEPLOYMENT_PROFILE": "standard",
         "INTERNAL_TLS": "off"}


def document() -> dict:
    sys.path.insert(0, str(ROOT))
    from app.api.api_server import app
    from headers import declare
    made = json.loads(json.dumps(app.openapi()))
    declare(made, app, ROOT)
    return made


def main(target: str) -> int:
    # The app does not load without its secrets. These are made here, open nothing and end with the process; the
    # database's address is one nothing listens on.
    os.environ.update(FIXED, DATABASE_URL="postgresql://none:none@127.0.0.1:1/none",
                      ENCRYPTION_KEY=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii"),
                      JWT_SECRET_KEY=secrets.token_hex(32), AUDIT_CHAIN_KEY=secrets.token_hex(32))
    logging.disable(logging.CRITICAL)
    target, back = Path(target).resolve(), os.getcwd()
    # Loading the app makes its folders where it runs, and reads the .env found there.
    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        try:
            made = document()
        finally:
            os.chdir(back)
    target.write_text(json.dumps(made, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
