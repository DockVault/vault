"""What the app-wide web socket passes to which connection (app/core/socket_frames.py).

Only three things travel: the Activity signal, to an administrator's own session; a notification nudge,
to the person it is for; and "your temporary credential signed in", to the account that made it. Besides
them, a catch-up frame that carries nothing, once the subscription stands again after it was down. A
temporary credential's socket gets none of them, and nobody gets the deployment-wide feed the Live
Monitor page used to show."""
import json
import re
import uuid
from pathlib import Path

import pytest

from app.core import audit_signal
from app.core import socket_frames as sf

pytestmark = pytest.mark.unit

OWNER = str(uuid.uuid4())
OTHER = str(uuid.uuid4())

ADMIN = sf.Viewer(user_id=OWNER, is_temporary=False, sees_activity=True)
USER = sf.Viewer(user_id=OWNER, is_temporary=False, sees_activity=False)
OTHER_ADMIN = sf.Viewer(user_id=OTHER, is_temporary=False, sees_activity=True)
# A temporary credential signs in as its account, so its socket has the account's id.
TEMP = sf.Viewer(user_id=OWNER, is_temporary=True, sees_activity=False)

ROW = str(uuid.uuid4())
SIGNAL = json.loads(audit_signal.message([(ROW, "sign_in")]))

NUDGE = {"event": {"type": "notification", "notification_type": "note_received", "target": "#notes",
                   "owner_user_id": OWNER}}
TEMP_SIGN_IN = {"event": {"type": "login", "title": "User logged in", "description": "alex logged in (temporary)",
                          "user": "alex", "ip": "203.0.113.9", "is_temporary": True,
                          "temp_username": "temp_contractor", "owner_user_id": OWNER,
                          "timestamp": "2026-09-27T08:00:00+00:00"}}
FLEET = [
    {"event": {"type": "upload", "title": "Upload completed", "user": "maria", "user_id": OTHER,
               "file_name": "q3-report.pdf", "vault_name": "Finance", "ip": "203.0.113.7"}},
    {"event": {"type": "download", "user": "maria", "owner_user_id": OTHER, "file_name": "a.pdf"}},
    {"event": {"type": "login", "user": "maria", "ip": "203.0.113.7", "is_temporary": False}},
    # A sign-in of the account itself, even marked as its own, is not one of its credentials signing in.
    {"event": {"type": "login", "user": "alex", "ip": "203.0.113.8", "is_temporary": False,
               "owner_user_id": OWNER}},
    {"event": {"type": "logout", "user": "maria"}},
    {"event": {"type": "security_incident", "title": "Failed second factor", "user": "maria"}},
    {"type": "operation_start", "user_id": OTHER, "file_name": "a.pdf"},
]


def test_an_administrator_gets_the_signal_with_only_ids_and_categories():
    assert sf.frame_for(ADMIN, sf.SIGNAL_CHANNEL, SIGNAL) == {
        "type": "activity", "events": [{"id": ROW, "category": "sign_in"}]}


@pytest.mark.parametrize("viewer", [USER, TEMP], ids=["user", "temporary credential"])
def test_nobody_else_gets_the_signal(viewer):
    assert sf.frame_for(viewer, sf.SIGNAL_CHANNEL, SIGNAL) is None


def test_a_signal_carrying_more_than_it_should_is_cut_back():
    loud = {"events": [{"id": ROW, "category": "files", "username": "maria", "vault_name": "Finance"}]}
    assert sf.frame_for(ADMIN, sf.SIGNAL_CHANNEL, loud) == {
        "type": "activity", "events": [{"id": ROW, "category": "files"}]}


def test_an_empty_signal_sends_no_frame():
    assert sf.frame_for(ADMIN, sf.SIGNAL_CHANNEL, {"events": []}) is None


@pytest.mark.parametrize("frame", FLEET, ids=lambda f: (f.get("event") or f)["type"])
@pytest.mark.parametrize("viewer", [ADMIN, OTHER_ADMIN, USER, TEMP],
                         ids=["admin", "other admin", "user", "temporary credential"])
def test_the_deployment_wide_feed_reaches_nobody(frame, viewer):
    assert sf.frame_for(viewer, sf.EVENTS_CHANNEL, frame) is None
    assert sf.worth_publishing(frame) is False


def test_a_nudge_reaches_only_the_person_it_is_for():
    assert sf.frame_for(USER, sf.EVENTS_CHANNEL, NUDGE) == NUDGE
    assert sf.frame_for(ADMIN, sf.EVENTS_CHANNEL, NUDGE) == NUDGE
    assert sf.frame_for(OTHER_ADMIN, sf.EVENTS_CHANNEL, NUDGE) is None
    assert sf.worth_publishing(NUDGE) is True


def test_a_temporary_credential_gets_no_nudge_for_its_account():
    assert sf.frame_for(TEMP, sf.EVENTS_CHANNEL, NUDGE) is None


def test_the_account_hears_when_its_temporary_credential_signs_in():
    frame = sf.frame_for(USER, sf.EVENTS_CHANNEL, TEMP_SIGN_IN)
    assert frame["event"] == {"type": "login", "is_temporary": True, "temp_username": "temp_contractor",
                              "ip": "203.0.113.9", "owner_user_id": OWNER,
                              "timestamp": "2026-09-27T08:00:00+00:00"}
    assert sf.worth_publishing(TEMP_SIGN_IN) is True


def test_another_temporary_credential_of_the_account_does_not():
    # It would learn the other credential's name and the address it signed in from.
    assert sf.frame_for(TEMP, sf.EVENTS_CHANNEL, TEMP_SIGN_IN) is None


def test_nobody_else_hears_it():
    assert sf.frame_for(OTHER_ADMIN, sf.EVENTS_CHANNEL, TEMP_SIGN_IN) is None


def test_a_frame_on_a_channel_the_socket_does_not_know_goes_nowhere():
    assert sf.frame_for(ADMIN, "security_alerts", SIGNAL) is None
    assert sf.frame_for(USER, "session_terminations", NUDGE) is None


def test_unknown_fields_on_a_forwarded_frame_are_left_out():
    loud = {"event": dict(NUDGE["event"], title="Note from maria: salary review", body="the text")}
    assert sf.frame_for(USER, sf.EVENTS_CHANNEL, loud) == NUDGE


def test_the_catch_up_frame_carries_nothing_and_a_temporary_credentials_socket_gets_none():
    """After the subscription was down (app/core/live_feed.py): a frame with no content, for each socket that
    receives frames; a temporary credential's socket receives none, so it is given none."""
    for viewer in (ADMIN, USER, OTHER_ADMIN):
        assert sf.catch_up_for(viewer) == {"type": "catch_up"}
    assert sf.catch_up_for(TEMP) is None
    given = sf.catch_up_for(USER)
    given["event"] = NUDGE["event"]
    assert sf.CATCH_UP == {"type": "catch_up"} and sf.catch_up_for(USER) == {"type": "catch_up"}, \
        "each socket is given a frame of its own"


# --- The socket itself ------------------------------------------------------------------------------

def _endpoint_source():
    src = (Path(__file__).resolve().parent.parent / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    start = src.index('@app.websocket("/ws/monitor")')
    return src[start:src.index("\n@app.", start + 1)]


def _send_events_body():
    handler = _endpoint_source()
    body = handler[handler.index("async def send_events():"):]
    return body[:body.index("async def receive_messages():")]


def _hub_source():
    return (Path(__file__).resolve().parent.parent / "app" / "core" / "live_feed.py").read_text(encoding="utf-8")


def test_the_socket_sends_every_published_message_through_the_rules():
    # The socket sends what the process's live sockets give it, and nothing else ...
    body = _send_events_body()
    sends = re.findall(r"websocket\.send_(?:json|text|bytes)\(", body)
    assert len(sends) == 1, sends
    assert "frame = await member.next_frame()" in body
    assert "await websocket.send_json(frame)" in body
    # ... and what they give each socket is the rule's frame for that socket's own viewer, when there is one.
    hub = _hub_source()
    fan_out = hub[hub.index("    def _fan_out("):hub.index("    # --- the session check")]
    assert "frame = socket_frames.frame_for(member.viewer, channel, data)" in fan_out
    assert fan_out.index("if frame is not None:") < fan_out.index("member.offer(frame)")
    assert fan_out.count(".offer(") == 1 and "for member in asked:" in fan_out
    # Besides those, only the catch-up after the subscription was down, as the rule gives it to each socket.
    catch_up = hub[hub.index("    def _catch_up("):hub.index("    def _fan_out(")]
    assert "frame = socket_frames.catch_up_for(member.viewer)" in catch_up
    assert catch_up.index("if frame is not None:") < catch_up.index("member.offer(frame)")
    assert catch_up.count(".offer(") == 1 and hub.count(".offer(") == 2


def test_the_socket_listens_to_every_channel():
    # One subscription for the process's live sockets (app/core/live_feed.py), on a client of its own.
    assert "await pubsub.subscribe(*socket_frames.CHANNELS)" in _hub_source()
    assert set(sf.CHANNELS) == {"activity_events", "audit_signal", "activity_events_shared"}


# --------------------------------------------------------------------------- a room that asks for a second factor

def test_a_frame_about_a_conversation_that_may_ask_for_a_second_factor_reaches_a_session_without_one_only_when_said():
    """A chat or group-call frame passes to a session that signed in without a second factor only when its publisher
    said the conversation does not ask for one (False, nothing else); a session with one gets it either way, and the
    field is never passed on. A session whose state is not known counts as one without."""
    strong = USER._replace(second_factor=True)
    assert USER.second_factor is False
    kinds = (("chat", {"chat_event": "message", "conversation_id": "c"}),
             ("group_call", {"call_event": "ended", "call_id": "k", "conversation_id": "c"}))
    for kind, extra in kinds:
        base = {"type": kind, "owner_user_id": OWNER, **extra}
        for said, plain_gets in ((False, True), (True, False), (None, False), ("false", False), (0, False)):
            event = dict(base) if said is None else dict(base, second_factor=said)
            assert (sf.frame_for(USER, sf.EVENTS_CHANNEL, {"event": event}) is not None) is plain_gets, (kind, said)
            assert sf.frame_for(USER._replace(second_factor="yes"), sf.EVENTS_CHANNEL,
                                {"event": event}) is None or plain_gets
            full = sf.frame_for(strong, sf.EVENTS_CHANNEL, {"event": event})
            assert full is not None and "second_factor" not in full["event"], (kind, said)
    # The other frames do not depend on it.
    assert sf.frame_for(USER, sf.EVENTS_CHANNEL, NUDGE) == NUDGE
    assert sf.frame_for(USER, sf.EVENTS_CHANNEL, TEMP_SIGN_IN) is not None


def test_the_socket_reads_the_second_factor_from_its_token_as_a_request_does():
    assert sf.second_factor_of_claims({"mfa_at": 1_700_000_000}) is True
    for claims in ({}, {"mfa_at": None}, {"mfa_at": 0}, {"mfa_at": "1700000000"}, {"mfa_at": 1.5}, None, "mfa_at"):
        assert sf.second_factor_of_claims(claims) is False, claims
    source = Path(__file__).resolve().parents[1].joinpath("app", "api", "api_server.py").read_text(encoding="utf-8")
    start = source.index("viewer = _socket_frames.Viewer(")
    assert "second_factor=_socket_frames.second_factor_of_claims(payload))" in source[start:start + 400]
