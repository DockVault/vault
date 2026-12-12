"""What a refusal of a session asks the browser to clear: the value of every Clear-Site-Data header the server sends.

"cache" and "storage" only, never cookies. A browser applies the cookies directive to the whole registrable
domain, not to this origin alone: a vault at vault.example.com answering an expired or malformed token with it
would sign the person out of every other site under example.com. The vault sets no cookie of its own, so it had
nothing to clear there. "storage" stays: the web app's sign-out on these answers relies on the browser emptying
this origin's storage.

Every place that sends the header uses this value (tests/test_clear_site_data.py holds them to it).
"""

CLEAR_SITE_DATA = '"cache", "storage"'
