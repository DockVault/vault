"""The preferences kept on the account for the Notes and Activity pages: which values are kept, and
which a temporary credential's session may not change. The server is the only place they are kept, so
a value it would not keep here is one the page never gets back."""
import pytest

from _bare_api_env import set_bare_api_env

pytestmark = pytest.mark.unit


def _api():
    set_bare_api_env()
    import app.api.api_server as S
    return S


@pytest.mark.parametrize("key,values", [
    ("hide_note_text", ("on", "off")),
    ("activity_page_size", ("25", "50", "100", "all")),
    ("activity_live", ("on", "off")),
    ("activity_range", ("24h", "7d", "30d", "all")),
    ("call_sounds", ("vault", "motif", "chime", "bells", "piano")),
])
def test_the_values_the_pages_offer_are_kept(key, values):
    S = _api()
    for v in values:
        assert S._sanitize_preferences({key: v}) == {key: v}


@pytest.mark.parametrize("key,value", [
    ("hide_note_text", True), ("hide_note_text", "1"), ("activity_page_size", 50),
    ("activity_page_size", "200"), ("activity_live", "yes"), ("call_sounds", "strings"), ("call_sounds", ""),
])
def test_anything_else_is_dropped(key, value):
    assert _api()._sanitize_preferences({key: value}) == {}


def test_the_update_model_accepts_each_key():
    S = _api()
    body = S.PreferencesUpdate(hide_note_text="on", activity_page_size="all", activity_live="off", call_sounds="bells")
    assert S._sanitize_preferences(body.model_dump(exclude_none=True)) == {
        "hide_note_text": "on", "activity_page_size": "all", "activity_live": "off", "call_sounds": "bells"}


def test_the_sets_of_call_sounds_are_the_ones_the_page_has():
    import re
    from pathlib import Path
    from app.core.chat_settings import SOUND_SETS
    root = Path(__file__).resolve().parent.parent / "static"
    offered = re.findall(r'<script src="/static/js/call-sounds/(\w+)\.js', (root / "index.html").read_text(encoding="utf-8"))
    assert tuple(offered) == SOUND_SETS
    assert sorted(p.stem for p in (root / "js" / "call-sounds").glob("*.js")) == sorted(SOUND_SETS)
    assert _api()._PREF_ALLOWED["call_sounds"] == {"vault", *SOUND_SETS}


def test_a_temporary_session_cannot_change_the_notes_activity_or_call_sound_choices():
    S = _api()
    assert S._PREF_NOT_FOR_TEMP_SESSIONS == {"hide_note_text", "activity_page_size", "activity_live",
                                             "activity_range", "call_sounds"}
    assert S._PREF_NOT_FOR_TEMP_SESSIONS <= set(S._PREF_ALLOWED)


def test_the_page_does_not_call_the_hide_setting_a_local_one():
    # "Hide note text" is kept on the account (hide_note_text above), not in the browser.
    from pathlib import Path
    html = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(encoding="utf-8")
    start = html.index("<!-- Notes Section.")
    comment = html[start:html.index("-->", start)]
    assert "local" not in comment
    assert "saved on the account" in " ".join(comment.split())


# --------------------------------------------------------------------------- what this release does not know

def _saved(stored, **given):
    """What the account holds after PUT /users/me/preferences with ``given`` over ``stored``, and the answer."""
    import uuid

    from _async_run import run_coroutine
    from _kept_db import kept_database
    api = _api()
    from app.core.models import RoleEnum, User, UserPreference
    with kept_database() as (make, _engine):
        session = make()
        ann = User(id=uuid.uuid4(), username="ann", password_hash="x", role=RoleEnum.USER, is_active=True)
        session.add(ann)
        session.commit()
        if stored is not None:
            session.add(UserPreference(user_id=ann.id, preferences=stored))
            session.commit()
        answer = run_coroutine(api.update_my_preferences(update=api.PreferencesUpdate(**given), current_user=ann,
                                                         db=session))
        session.expire_all()
        kept = session.query(UserPreference).filter(UserPreference.user_id == ann.id).one().preferences
        session.close()
    return kept, answer


def test_a_save_keeps_what_a_later_release_stored_and_answers_only_what_it_knows():
    """Mutations: the unknown entry dropped, or answered: caught."""
    later = {"theme": "dark", "from_a_later_release": {"seen": "0.42.0"}}
    kept, answer = _saved(later, theme="light")
    assert kept == {"theme": "light", "from_a_later_release": {"seen": "0.42.0"}}
    assert answer["theme"] == "light" and "from_a_later_release" not in answer


def test_a_known_preference_with_a_value_that_is_none_of_its_own_is_still_dropped():
    """Mutation: every stored entry kept as it stands: caught."""
    kept, _answer = _saved({"theme": "mauve", "density": "compact"}, call_sounds="bells")
    assert "theme" not in kept and kept["call_sounds"] == "bells"


def test_no_request_writes_an_entry_the_vault_does_not_know():
    kept, answer = _saved(None, theme="dark", from_a_later_release="x")
    assert kept == {"theme": "dark"} and "from_a_later_release" not in answer
