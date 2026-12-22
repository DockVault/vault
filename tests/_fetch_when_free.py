"""The web app's own ``_fetchWhenFree`` (static/js/app.js), for the Node harnesses that lift the code that calls it: a
request sent again while the server answers busy. ``with_it`` puts it before a harness that uses it, with nobody signed
in: an upload's request notes the page's session as it goes out, and a harness that needs one sets its own."""
import re
from pathlib import Path

APP_JS = Path(__file__).resolve().parents[1] / "static" / "js" / "app.js"


def shipped() -> str:
    js = APP_JS.read_text(encoding="utf-8")
    most = re.search(r"^const SIGN_OUT_RETRY_MOST_MS = \d+;$", js, re.M).group(0)
    after = re.search(r"^function _retryAfterMs\(value\) \{\n.*?^\}\n", js, re.M | re.S).group(0)
    start = js.index("const BUSY_RETRIES = ")
    refused = js[js.index("const VAULT_PASSWORD_REFUSED = "):js.index("\nfunction apiRequest(")]
    return most + "\n" + after + js[start:js.index("\n}\n", start) + 3] + refused


def with_it(harness: str) -> str:
    return harness if "_fetchWhenFree(" not in harness else "globalThis.authToken = null;\n" + shipped() + harness
