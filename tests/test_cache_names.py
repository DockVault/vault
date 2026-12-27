"""One list says how the names of the vault's own keys in the cache begin (app/core/cache_names.py), and it is whole:
every name app/ gives a key is read from the source (tests/_cache_key_names.py) and looked for in it."""
import pytest

import _cache_key_names as source
from app.core import cache_names

pytestmark = pytest.mark.unit

# The commands whose key the reader cannot follow back to a piece of text, and where it comes from.
EXPLAINED = {
    ("core/address_removal.py", "_cache"): "a key the cache named, which ours() is asked about first",
    ("core/address_removal.py", "_under_way"): "the same",
    ("core/push_notices.py", "_give_back"): "a key _first_in() took a moment before",
    ("core/upload_marker.py", "list_folder"): "a marker place() or claim() put into the folder's own list",
}
# Commands on a client of the cache that name no key.
NO_KEY = {"Redis", "bgrewriteaof", "bgsave", "config_get", "execute", "info", "ping", "pipeline", "publish", "pubsub",
          "read", "register_script", "scan_iter", "slowlog_get", "slowlog_reset"}


def test_every_name_the_vault_gives_a_key_is_in_the_list():
    missing = {name: where for name, where in source.found().items() if not cache_names.ours(name)}
    assert not missing, f"not in app/core/cache_names.py BEGINNINGS: {missing}"
    assert set(source.unread()) == set(EXPLAINED), "a key whose name cannot be read: say in EXPLAINED where it is from"


def test_the_reader_sees_every_command_and_the_names_known_to_be_there():
    """Control: it finds nothing missing only because it looks everywhere."""
    assert source.commands() <= {*source.COMMANDS, *NO_KEY}, "a command the reader does not know: does it name a key?"
    known = {"rate_limit:", "rate_limit:vault:", "rate_limit:ws_connect:", "publiclink_redeem_ip:", "sso:state:",
             "room_invitation_ip:", "security:failed_login:", "otp:", "receiver:wrong:", "login_phantom:", "signup_ip:",
             "admin_access_refused_outside:", "upload_marker:v=", "sign_in_finish:",
             "calendar_bring_in:"}                       # a constant, given to a function another one runs
    assert known <= set(source.found())


def test_no_beginning_takes_in_every_name():
    assert all(len(name) >= 4 and ":" in name or name.endswith("since") for name in cache_names.BEGINNINGS)
    assert len(set(cache_names.BEGINNINGS)) == len(cache_names.BEGINNINGS)
    for name in ("shop:cart:10.1.2.3", "allowlist:198.51.100.7", "geo:cache:192.0.2.44", "sess:1", ""):
        assert not cache_names.ours(name)
