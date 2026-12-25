"""The secure rooms' page in source (static/js/rooms.js, its wiring in app.js, auth-boot.js, index.html, chat.js).

  * the page puts text in with textContent only: no HTML is built from what the server says;
  * an invitation's token leaves the address bar before anything is fetched, never sits in storage, and the
    invitation's page sends a session only where the person chooses to join with the account signed in;
  * an invitation link is the invitation page before any cached session is opened (auth-boot.js, app.js);
  * the side menu's Rooms item stays hidden until the server answers, and the page is decided like Chats;
  * an account from outside the vault has only Rooms in its side menu, and lands there;
  * a channel shows in the Rooms page only, takes no attachments, and the chat of an account that reaches channels
    only lists no conversations and sends no presence;
  * the chat's configuration tells the page whether the account reaches channels.
"""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

# What would turn text into markup or code. Spelled in parts: they are only searched for here.
SINKS = tuple("".join(parts) for parts in (
    ("inner", "HTML"), ("outer", "HTML"), ("insertAdjacent", "HTML"), ("document.", "write"),
    ("ev", "al("), ("new ", "Function"),
))


def _read(*parts):
    return (ROOT.joinpath(*parts)).read_text(encoding="utf-8")


def _function(source, name):
    """The body of ``function name(`` / ``async function name(`` in ``source``, by its braces."""
    m = re.search(r"(?:async\s+)?function\s+" + re.escape(name) + r"\s*\(", source)
    assert m, name
    start = source.index("{", m.end())
    depth = 0
    for i in range(start, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
    raise AssertionError(name)


def test_the_page_builds_no_html_from_text():
    src = _read("static", "js", "rooms.js")
    for sink in SINKS:
        assert sink not in src, sink


def test_the_invitation_token_leaves_the_address_bar_first_and_is_never_stored():
    app = _read("static", "js", "app.js")
    i = app.index("get('room_invitation')")
    block = app[i:i + 600]
    assert block.index("history.replaceState") < block.index("initInviteFlow(")
    # Before the account invitation and the reset link, and before any session is opened.
    assert i < app.index("get('invite')") < app.index("const resetToken = _takeResetLink();")
    flow = _function(_read("static", "js", "rooms.js"), "initInviteFlow")
    for store in ("localStorage.setItem", "sessionStorage.setItem", "document.cookie"):
        assert store not in flow, store
    # No request of the card carries this browser's session (its cookie stays behind) but the one that names it...
    assert flow.count("credentials:") == 1 and "credentials: session ? 'same-origin' : 'omit' });" in flow
    assert "if (session) Object.assign(headers, authHeaders(session));" in flow
    assert "Bearer" not in flow and "Authorization" not in flow
    # ...and the session goes only with the join the person chose.
    assert flow.count(", stored)") == 1
    join = flow[flow.index("'/room-invitations/join'"):]
    assert join.index(", stored)") < join.index("\n")
    # An address another sign-up holds unconfirmed: taken only by a press of its own button, after the server said so.
    assert "take_address: takeAddress" in flow and "() => account(true))" in flow and "() => account(false))" in flow
    assert "take.hidden = e.code !== 'unconfirmed_sign_up'" in flow
    for path in ("'/room-invitations/look'", "'/room-invitations/code'", "'/room-invitations/accept'"):
        line = flow[flow.index(path):]
        line = line[:line.index("\n")]
        assert "stored" not in line, path


def test_the_invitation_page_asks_only_an_account_from_outside_to_sign_in():
    """Only an account from outside joins through an invitation (app/core/rooms.py ONLY_FROM_OUTSIDE). The page told
    anyone with an account that holds the address to sign in and open the link again, which ends in a refusal for an
    account of the vault's own."""
    flow = re.sub(r"'\s*\+\s*'", "", _function(_read("static", "js", "rooms.js"), "initInviteFlow"))
    assert ("Already have an account from outside on this vault with that address? Sign in, then open this link "
            "again. Otherwise make one:") in flow
    assert "Already have an account on this vault" not in flow


def test_an_invitation_link_is_its_page_before_any_cached_session():
    boot = _read("static", "js", "auth-boot.js")
    assert "(invite|room_invitation)=" in boot
    # The first question there only finds out whether the page may keep anything; what it answers is not looked at.
    asked = "localStorage.getItem('authToken')"
    assert boot.count("\n        " + asked + ";\n") == 1
    assert boot.index("(invite|room_invitation)=") < boot.index("= " + asked)


def test_the_rooms_item_waits_for_the_server():
    html = _read("static", "index.html")
    item = re.search(r'<a [^>]*id="nav-rooms"[^>]*>', html).group(0)
    assert 'data-section="rooms"' in item and "display:none" in item.replace(" ", "")
    assert 'id="rooms-section"' in html and 'id="rooms-root"' in html
    assert html.index("/static/js/chat.js") < html.index("/static/js/rooms.js")
    app = _read("static", "js", "app.js")
    deciding = re.search(r"navBeginDeciding\(user\.role === 'admin' \? (\[[^\]]*\])\s+: (\[[^\]]*\])\)", app)
    assert deciding and all("'rooms'" in g for g in deciding.groups())
    assert "navDecided('rooms')" in _function(_read("static", "js", "rooms.js"), "start")
    opened = app[app.index("} else if (section === 'rooms') {"):]
    assert "window.Rooms.openPage()" in opened[:120]
    assert "window.Rooms.reset()" in app


def test_someone_from_outside_has_rooms_only():
    css = _read("static", "css", "rooms.css")
    assert re.search(r'html\[data-guest\]\s+\.sidebar-item\[data-section\]:not\(\[data-section="rooms"\]\)\s*\{\s*'
                     r'display:\s*none\s*!important', css)
    app = _read("static", "js", "app.js")
    home = _function(app, "navHome")
    assert "data-guest" in home and "'rooms'" in home and "'dashboard'" in home
    nav = _function(app, "navigateToSection")
    assert "navHome()" in nav and "'dashboard'" not in nav
    rooms = _read("static", "js", "rooms.js")
    start = _function(rooms, "start")
    # The guest shell follows the server's guest_shell (the rule for people from outside), never the role alone:
    # an upgrade keeps an account from outside its whole menu while the rule is off.
    menu = _function(rooms, "showMenu")
    assert "guestShell(!!(R.config && R.config.guest_shell))" in menu and "showMenu()" in start
    assert "config.external" not in menu + start + _function(rooms, "turnedOff") + _function(rooms, "lookAgain")
    assert start.index("generation !== R.generation") < start.index("R.config = config")
    reset = _function(rooms, "reset")
    assert "guestShell(false)" in reset and "R.generation += 1" in reset and "R.loading = null" in reset


def test_a_channel_stays_on_the_rooms_page():
    chat = _read("static", "js", "chat.js")
    put = _function(chat, "putConversation")
    head = put[:put.index("S.conversations.findIndex")]
    assert "S.channels.has(" in head and "return;" in head
    assert "!!(c && c.room_id && !inChannel(this))" in chat      # a channel's files only in the channel's own view
    assert "if (S.roomsOnly) return;" in _function(chat, "refreshListSoon")
    assert "S.roomsOnly" in _function(chat, "heartbeat")
    start = _function(chat, "start")
    only = start[start.index("S.config.channels"):]
    only = only[:only.index("return null")]
    assert "S.roomsOnly = true" in only and "buildPage()" not in only and "loadConversations" not in only
    assert "S.roomsOnly = false" in _function(chat, "reset")


def test_the_chat_configuration_says_whether_channels_are_reached():
    src = _read("app", "api", "chat_router.py")
    body = src[src.index("def chat_config("):]
    body = body[:body.index("\n\n\n")]
    assert '"channels": rooms_core.refusal(current_user) is None' in body


def test_the_page_offers_no_way_to_lift_internal_only():
    rooms = _read("static", "js", "rooms.js")
    assert "Open to all" not in rooms and "internal_only: !channel.internal_only" not in rooms
    assert "!R.config.external && !channel.internal_only" in rooms


def test_the_channel_shown_is_the_one_the_list_marks():
    """The channel is chosen before the list is drawn: on a room's first opening no channel was asked for yet, and the
    list marked none while General opened (found by the browser test). On a phone's list of channels, before one is
    picked, none is shown and so none is marked."""
    src = (ROOT / "static" / "js" / "rooms.js").read_text(encoding="utf-8")
    body = src[src.index("async function showChannels("):src.index("async function openChannel(")]
    assert body.index("const wanted = ") < body.index("const shown = ") < body.index("R.channels.forEach(")
    assert "const shown = turns ? null : wanted;" in body
    assert "(shown && c.id === shown.id ? ' active' : '')" in body
    assert "c.id === R.channelId ? ' active'" not in body


def test_an_account_from_outside_asks_the_dashboard_for_nothing_it_is_refused():
    """Signed in, the dashboard asked an account from outside for its vaults and temporary credentials, which it may
    not see: two refusals in the browser's console. It asks one question now, which leaves out what is not theirs."""
    src = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    stats = src[src.index("async function loadDashboardStats("):]
    stats = stats[:stats.index("\n}\n")]
    assert re.findall(r"apiRequest\('([^']+)'", stats) == ["/api/dashboard/mine"]
    # And no main vault is made for somebody who may hold none.
    assert stats.index("currentUser.role === 'external' && !hasPermission('VAULT_VIEW')") < stats.index(
        "if (!noVaults && window.MainVault")


def test_the_invitations_code_can_be_typed_on_a_phone():
    """The emailed code has letters in it: a numeric keypad, which a phone showed, could not type it."""
    flow = _function(_read("static", "js", "rooms.js"), "initInviteFlow")
    assert "const code = field('Code from the email', 'text', 'off');" in flow
    assert "inputMode" not in flow and "code.input.autocapitalize = 'none';" in flow
    # An upper-case entry is the same code, and a refusal of either join button is brought into view.
    assert flow.count("code.input.value.trim()") == flow.count("code.input.value.trim().toLowerCase()") == 2
    assert flow.count("catch (e) { refused(e.message); ") == 2 and "status.scrollIntoView(" in flow


def test_a_rooms_vault_opens_from_the_rooms_page_and_back_returns_there():
    """Back from a room's files went to the vault list (which an account from outside has not), and the side menu
    marked Vaults meanwhile: a room vault opens from Rooms, and Back reopens the room kept in memory, or in the tab's
    storage after a refresh."""
    rooms = _read("static", "js", "rooms.js")
    assert "openVault(vaultId, { from: 'rooms', still:" in _function(rooms, "openFiles")
    app = _read("static", "js", "app.js")
    origins = app[app.index("const VAULT_ORIGIN_SECTIONS"):]
    assert "'rooms'" in origins[:origins.index("\n")]
    close = _function(app, "closeVault")
    assert "window.Rooms.openPage()" in close
    assert close.index("navItemRefused(") < close.index("saveNavState(")
    # Kept with the account's id, and dropped at sign-out and on going back to the list.
    assert "user: myId()" in _function(rooms, "remember")
    assert "forget()" in _function(rooms, "reset") and "forget()" in _function(rooms, "listPage")
    assert "listPage(keep)" in _function(rooms, "showList")


def test_without_mail_the_invitations_page_names_the_way_in_that_remains():
    """Without mail the page said only that nobody new could join: it names the way in that remains, an account an
    administrator makes with the address, used to open the link signed in. The rule that the address is proven
    stays: the server takes no unproven address (app/core/rooms.py accept_signed_in).

    The account must be one from outside: made with the Create User dialog's first role, User, the link refuses it
    (app/core/rooms.py ONLY_FROM_OUTSIDE). It must hold an address the room's list lets in, and unlike an account a
    room's invitation makes, it takes a user place."""
    invitations = re.sub(r"'\s*\+\s*'", "", _function(_read("static", "js", "rooms.js"), "showInvitations"))
    invitations = invitations.replace("\\'", "'")
    assert "does not send email" in invitations
    assert ("an administrator of this vault makes them an account from outside (Users, Create User, role External) "
            "with an address this room's list lets in; that account takes one of the vault's user places. They then "
            "open the invitation link while signed in to it.") in invitations
    assert "makes their account with their address" not in invitations
    # The places it names, as the Users page labels them.
    page = _read("static", "index.html")
    assert '<use href="#i-plus"/></svg> Create User</button>' in page
    assert '<option value="external">External</option>' in page


def test_the_inviters_hint_says_an_invitation_is_for_someone_from_outside():
    """Only an account from outside joins through an invitation: a colleague invited by address is refused at the
    link. The hint says so before the invitation is made, and where the vault's own people are added instead (for a
    manager of the vault's own: one from outside adds none of them)."""
    invitations = _function(_read("static", "js", "rooms.js"), "showInvitations").replace("\\'", "'")
    hint = invitations[invitations.index("const hint = "):]
    hint = hint[:hint.index(");\n") + 2]
    assert "'An invitation is for someone from outside this vault'" in hint
    assert ("(R.config.external ? '. ' : ': add the vault's own people from People (Add someone from this vault). ')"
            in hint)
    assert "'It works once, for the address it names, for seven days. The address must be on the room's list.'" in hint
    rooms = _read("static", "js", "rooms.js")
    assert "'Add someone from this vault', () => addInternal(room)" in rooms and "['people', 'People']" in rooms


def test_no_request_takes_its_room_from_what_the_page_holds_at_that_moment():
    """The room a page is about to become is not the one it shows: a control's request names the room the control was
    drawn for, which it is given. Only the reading that follows the open room asks for that one."""
    rooms = _read("static", "js", "rooms.js")
    assert "enc(R.room" not in rooms and "enc(R.channelId" not in rooms
    assert not re.search(r"(?:api|post|patch|put|del|fetch)\([^;\n]*\bR\.(?:room|asked|wanted)\b", rooms)


def test_the_room_cards_meta_line_and_the_invitations_list_are_styled():
    """Two classes the rooms page gives its elements had no rule in its stylesheet."""
    css = _read("static", "css", "rooms.css")
    assert re.search(r"(^|\n|,\s*)\.rooms-card-meta\s*\{", css)
    assert re.search(r"(^|\n|,\s*)\.rooms-invitations\s*\{", css)


def test_add_files_is_offered_before_the_vault_exists_only_where_it_can_be_made():
    """Before a channel's vault exists, Add files makes it; someone required to make zero-knowledge vaults may not,
    so the button was shown and then refused. The room's list of vaults says whether the caller may make it."""
    src = _read("static", "js", "rooms.js")
    body = _function(src, "mayAddFiles")
    assert "return vault ? !!vault.can_add : answer.may_make_channel_vault === true;" in body
    assert ": true;" not in body
