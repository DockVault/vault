"""What a refusal of a session asks the browser to clear: the value of every Clear-Site-Data header the server sends.

"cache" and "storage" only, never cookies. A browser applies the cookies directive to the whole registrable domain,
not to this origin alone: a vault at vault.example.com answering an expired or malformed token with it would sign the
person out of every other site under example.com. The vault's one cookie, the web app's session, is removed by its
name when the page signs out (app/core/session_cookie.py).

A session that only ran out is refused without the header (app/core/security.py only_ran_out), as one that was signed
out is. The browser would drop the vault's service worker with the storage, and with it the push address of the notices
a person turned on, which go on without names after their sign-in has ended (app/core/push_notices.py); and the scripts
and styles it keeps, to load them all again. The page clears what is the person's own when it signs out on the refusal
(static/js/app.js logout), at the next visit when no page was open.

Every place that sends the header uses this value (tests/test_clear_site_data.py holds them to it).
"""

CLEAR_SITE_DATA = '"cache", "storage"'
