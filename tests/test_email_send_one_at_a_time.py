"""A template sent to many people from Email Studio (app/api/email_studio_router.py, send_template): each person's
message is made when it is their turn and is gone before the next one is made, each picture is read once, and a template
whose pictures are more than one message may carry is refused before anything is sent. Offline, over the application's
own route with a mail server that only looks at what it is given."""
# ruff: noqa: F811 -- the fixtures are imported by name and used as parameters
import smtplib
import weakref

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_email_send import _FakeSMTP  # noqa: E402
from test_host_accounts import _insert, _rows, world  # noqa: E402,F401
from test_run_admin_kept_from_people import personal  # noqa: E402,F401
from test_run_admin_link import linked  # noqa: E402,F401
from test_run_admin_refusals import _call, team  # noqa: E402,F401
from test_run_admin_settings import settings  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.api import email_studio_router as studio  # noqa: E402
from app.core import email_send, fixed_step_up  # noqa: E402

pytestmark = pytest.mark.unit

MB = 1024 * 1024
PEOPLE = [f"person{n}@example.com" for n in range(6)]


class _Looks(_FakeSMTP):
    """Takes a message, and looks at how many of those that were made are there."""
    made, there, taken = [], [], []

    @staticmethod
    def look():
        _Looks.there.append(sum(one() is not None for one in _Looks.made))

    def send_message(self, msg):
        super().send_message(msg)
        self.sent.clear()                                  # what a mail server was given is no longer the vault's
        _Looks.look()
        pictures = [part.get_content() for part in msg.walk() if part.get_content_maintype() == "image"]
        _Looks.taken.append((msg["To"], pictures, msg.get_body(("plain",)).get_content()))


@pytest.fixture
def mail(settings, monkeypatch):
    w = settings.w
    _Looks.made, _Looks.there, _Looks.taken = [], [], []
    monkeypatch.setattr(fixed_step_up, "enforce", lambda *a, **k: None)
    monkeypatch.setattr(smtplib, "SMTP", _Looks)
    build, read = email_send.build_message, studio._load_resource
    settings.read = []

    def built(*a, **k):
        _Looks.look()
        msg = build(*a, **k)
        _Looks.made.append(weakref.ref(msg))
        return msg
    monkeypatch.setattr(email_send, "build_message", built)
    monkeypatch.setattr(studio, "_load_resource", lambda db, rid: settings.read.append(rid) or read(db, rid))

    def template(*sizes, twice=False):
        pictures = [_insert(w, "email_resources", filename=f"{n}.png", content_type="image/png", byte_size=size,
                            data=bytes([n]) * size) for n, size in enumerate(sizes)]
        shown = "".join(f'<img data-resource-id="{one}">' for one in pictures) * (2 if twice else 1)
        return pictures, _insert(w, "email_templates", name="News", subject="News for {{user.email}}",
                                 body_html=f"<p>Hello {{{{user.email}}}}</p>{shown}")
    settings.make = template
    settings.send = lambda one, to=PEOPLE: _call(w, settings.root, "POST", f"/email/templates/{one}/send",
                                                 {"addresses": list(to)})
    return settings


def test_one_message_is_there_at_a_time_and_a_picture_is_read_once(mail):
    """Mutations: all of them made before the first is sent; the one before kept while the next is made, by the maker or
    by the sender: caught."""
    pictures, template = mail.make(40_000, 50_000, twice=True)
    status, said = mail.send(template)
    assert status == 200 and (said["sent"], said["attempted"], said["recipients"]) == (6, 6, 6)
    assert _Looks.there == [0, 1] * 6                       # as the next one is made, and as it is sent
    assert mail.read == [str(one) for one in pictures]
    for (to, images, text), person in zip(_Looks.taken, PEOPLE, strict=True):
        assert to == person and f"Hello {person}" in text
        assert images == [b"\0" * 40_000, b"\1" * 50_000]


def test_pictures_that_are_too_much_for_one_message_are_refused_and_nothing_is_sent(mail):
    """Counted as they travel, a third larger than they are. Mutations: no bound; the pictures counted as they are;
    the rest read all the same: caught."""
    pictures, template = mail.make(5 * MB, 5 * MB, 5 * MB // 2, 1000)
    status, said = mail.send(template)
    assert status == 400 and "larger than about 12 MB together" in said["detail"]
    assert _Looks.made == [] and _Looks.taken == []
    assert mail.read == [str(one) for one in pictures[:3]]
    assert not _rows(mail.w, "audit_logs", action="email_template_sent")


def test_pictures_up_to_the_bound_are_sent(mail):
    _pictures, template = mail.make(5 * MB, 5 * MB, 2 * MB - 10)
    status, said = mail.send(template, PEOPLE[:2])
    assert (status, said["sent"]) == (200, 2) and _Looks.there == [0, 1, 0, 1]


def test_somebody_whose_message_cannot_be_made_is_named_and_the_others_get_theirs(mail, monkeypatch, capsys):
    _pictures, template = mail.make(1000)
    render = studio.email_sanitize.render_subject

    def fails(subject, ctx):
        if PEOPLE[1] in ctx.values():
            raise RuntimeError(f"no message for {PEOPLE[1]}")
        return render(subject, ctx)
    monkeypatch.setattr(studio.email_sanitize, "render_subject", fails)
    status, said = mail.send(template, PEOPLE[:3])
    assert status == 200 and (said["sent"], said["attempted"], said["recipients"]) == (2, 2, 3)
    assert {one["recipient"]: one["error"] for one in said["results"]} == {
        PEOPLE[0]: None, PEOPLE[1]: "message build failed", PEOPLE[2]: None}
    (row,) = _rows(mail.w, "audit_logs", action="email_template_sent")
    assert (row["details"]["sent"], row["details"]["failed"], row["details"]["errors"]) == (2, 0, 1)
    logged = capsys.readouterr().out
    assert "message build failed: RuntimeError" in logged and PEOPLE[1] not in logged
