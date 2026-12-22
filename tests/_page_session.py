"""The session a page test puts into the browser's storage, where the web app keeps its own.

The web app keeps a marker there, "session.<what it shows>.<session id>", never a token: the token is in a cookie its
scripts cannot read (app/core/session_cookie.py). Anything else under that key was left by an earlier release: the page
drops it at its load and shows the sign-in screen. A test that needs a page with a session stores this marker; the
server it talks to (a stand-in, or the vault, which refuses it) decides what the session is worth.
"""

# A marker that shows nothing (no end of the session either: the page asks for no renewal), of the session "stand-in".
STAND_IN_MARKER = "session.e30.stand-in"
