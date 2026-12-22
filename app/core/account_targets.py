"""The addresses that open "Your account" in the web app, on the tab they name: what a notice about a person's own
account carries as its target, and what an emailed link ends with (after the public address and a "/").

The page knows the same forms (_ACCOUNT_TARGET in static/js/app.js), and opens the first tab for one it does not know.
Nothing else in app/ writes such an address out: tests/test_account_targets.py holds the two together."""

PROFILE = "#profile"            # the name, the photo, the address, the role
SIGN_IN = "#profile/sign-in"    # the password, the second factor, passkeys, the providers
SFTP = "#profile/sftp"          # SFTP access and the SSH keys

ALL = (PROFILE, SIGN_IN, SFTP)
