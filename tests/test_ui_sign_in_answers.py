"""What the sign-in screen says when a sign-in does not go through.

Only the vault can say that a password, a code or a passkey is wrong. A server in front of it that answers in its place,
a refusal for too many requests with no word of the vault's, and no answer at all say nothing about what was given, and
the screen says that; before, a 502 read "Invalid credentials". The vault's own sentences are shown as they are.

Lanes:
  * unit -- the choice of the sentence, run in Node from the page's own code.
  * ui   -- the password, the code after it and a passkey, in the browser. The answers are stood in for, so these need
            the page and nothing of an account; one sign-in goes to the vault itself.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

ROOT = Path(__file__).resolve().parent.parent
WRONG = "Invalid username or password"
BUSY = "Signing in is busy right now. Try again in a moment."
WAIT = "Too many login attempts. Please try again in 40 seconds."
PAUSED = "This account is paused."
NOTHING = "The vault did not answer. This says nothing about your "
TOO_MANY = "The vault is busy. This says nothing about your "
PASSWORD = "password. Try again in a moment."
CODE = "code. Try again in a moment, with the code your app shows then."
RECOVERY = "recovery code. Try again in a moment, and use another one if it is refused then."
PASSKEY = "passkey. Try again in a moment."
HTML = {"content_type": "text/html", "body": "<html><h1>502 Bad Gateway</h1></html>"}

# name -> (the answer, None for none at all; what is said: the vault's own sentence, or how the page's begins)
ANSWERS = {
    "a page of the server in front, 502": ({"status": 502, **HTML}, NOTHING),
    "an internal error in plain text": ({"status": 500, "content_type": "text/plain", "body": "Internal Server Error"},
                                        NOTHING),
    "a 503 with nothing in it": ({"status": 503, "body": ""}, NOTHING),
    "a 504 in JSON without a sentence": ({"status": 504, "json": {"message": "Endpoint request timed out"}}, NOTHING),
    "a 401 of the server in front": ({"status": 401, **HTML}, NOTHING),
    "a 401 in JSON that is not the vault's": ({"status": 401, "json": {"error": "unauthorized"}}, NOTHING),
    "a 403 page of a firewall": ({"status": 403, **HTML}, NOTHING),
    "too many requests, said by the server in front": ({"status": 429, **HTML}, TOO_MANY),
    "a sign-in page with status 200": ({"status": 200, **HTML}, NOTHING),
    "no answer": (None, NOTHING),
    "the vault: busy": ({"status": 503, "json": {"detail": BUSY}}, BUSY),
    "the vault: too many": ({"status": 429, "json": {"detail": WAIT}}, WAIT),
    "the vault: a sentence inside its detail": ({"status": 403, "json": {"detail": {"message": PAUSED}}}, PAUSED),
}


# --------------------------------------------------------------------------- unit lane

def _says(cases: list) -> list:
    js = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
    words = js[js.index("const _SIGN_IN_AGAIN = {"):]
    code = words[:words.index("\n};\n") + 4]
    choice = js[js.index("function _signInRefusal("):]
    code += choice[:choice.index("\n}\n") + 3]
    node = shutil.which("node")
    assert node, "Node is required: this test cannot be skipped into passing"
    done = subprocess.run([node, "-e", code + f"""
        console.log(JSON.stringify({json.dumps(cases)}.map(([status, data, given]) =>
            _signInRefusal(status && {{ status }}, data, given, 'OTHERWISE'))));"""],
        capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.mark.unit
def test_only_the_vaults_own_sentence_speaks_of_what_was_given():
    """(mutations: a 401, a 429 or a 5xx without a sentence taken for the vault's refusal; its own sentence left out
    -> red.)"""
    assert _says([
        [401, {"detail": WRONG}, "password"], [503, {"detail": BUSY}, "totp"],
        [403, {"detail": {"message": PAUSED}}, "password"],
        [None, None, "password"], [502, None, "password"], [401, None, "password"], [401, {}, "totp"],
        [200, None, "passkey"],
        [500, {"detail": ""}, "recovery"], [429, None, "passkey"], [429, {"detail": None}, "password"],
        [422, {"detail": [{"msg": "Field required"}]}, "password"], [400, {}, "passkey"], [404, None, "password"],
    ]) == [
        WRONG, BUSY, PAUSED,
        NOTHING + PASSWORD, NOTHING + PASSWORD, NOTHING + PASSWORD, NOTHING + CODE, NOTHING + PASSKEY,
        NOTHING + RECOVERY, TOO_MANY + PASSKEY, TOO_MANY + PASSWORD,
        "OTHERWISE", "OTHERWISE", NOTHING + PASSWORD,
    ]


# --------------------------------------------------------------------------- ui lane

def _answers(page: Page, path: str, answer) -> list:
    asked = []

    def give(route):
        asked.append(route.request.post_data_json)
        if answer is None:
            route.abort("connectionreset")
        else:
            route.fulfill(**answer)
    page.unroute(path)
    page.route(path, give)
    return asked


def _words(said: str, given: str) -> str:
    return said + given if said in (NOTHING, TOO_MANY) else said


@pytest.fixture
def screen(page: Page):
    page.goto("/")
    expect(page.locator("html[data-sign-in-ready]")).to_have_count(1, timeout=20000)
    expect(page.locator("#login-screen")).to_be_visible()
    return page


@pytest.mark.ui
def test_a_password_is_called_wrong_by_the_vault_alone(screen: Page):
    """(mutation: "Invalid credentials" for an answer without a sentence -> red.)"""
    screen.fill("#username", "somebody")
    screen.fill("#password", "not-looked-at-1")
    for name, (answer, said) in ANSWERS.items():
        asked = _answers(screen, "**/auth/login", answer)
        screen.click("#login-submit")
        expect(screen.locator("#login-error"), name).to_have_text(_words(said, PASSWORD))
        # What was typed stands, and the same button sends it again.
        assert screen.input_value("#username") == "somebody", name
        assert screen.input_value("#password") == "not-looked-at-1", name
        expect(screen.locator("#login-submit"), name).to_be_enabled()
        assert len(asked) == 1, name
    # And the vault itself.
    screen.unroute("**/auth/login")
    screen.fill("#username", "nobody-of-this-name")
    screen.click("#login-submit")
    expect(screen.locator("#login-error")).to_have_text(WRONG)


@pytest.mark.ui
@pytest.mark.parametrize("given", ["totp", "recovery"])
def test_a_code_is_called_wrong_by_the_vault_alone(screen: Page, given):
    """(mutation: "That code is not valid." for an answer without a sentence -> red.)"""
    _answers(screen, "**/auth/login", {"status": 200, "json": {
        "second_factor_required": True, "pre_auth_token": "stand-in", "methods": ["totp", "recovery"]}})
    screen.fill("#username", "somebody")
    screen.fill("#password", "not-looked-at-1")
    screen.click("#login-submit")
    code = screen.locator("#sf-code-input")
    expect(code).to_be_visible()
    if given == "recovery":
        screen.get_by_text("Use a recovery code instead").click()
    code.fill("123456")
    said_in = screen.locator("#login-second-factor .alert-error")
    for name, (answer, said) in ANSWERS.items():
        asked = _answers(screen, "**/auth/second-factor/verify", answer)
        screen.get_by_role("button", name="Verify").click()
        expect(said_in, name).to_have_text(_words(said, CODE if given == "totp" else RECOVERY))
        expect(screen.get_by_role("button", name="Verify"), name).to_be_enabled()
        assert code.input_value() == "123456", name
        assert asked == [{"method": given, "code": "123456"}], name


# A browser that has passkeys and gives one at once.
GIVES_A_PASSKEY = """() => { window.Passkeys = { ...window.Passkeys, supported: () => true,
    get: async () => ({ id: 'stand-in' }) }; }"""
OPTIONS = {"status": 200, "json": {"challenge_id": "stand-in", "options": {}, "expires_in": 300}}


@pytest.mark.ui
@pytest.mark.parametrize("step", ["options", "verify"])
def test_a_passkey_is_called_refused_by_the_vault_alone(screen: Page, step):
    """At the sign-in itself. (mutation: "That passkey was not accepted." for an answer without a sentence -> red.)"""
    screen.evaluate(GIVES_A_PASSKEY)
    _answers(screen, "**/auth/passkeys/sign-in/options", OPTIONS)
    for name, (answer, said) in ANSWERS.items():
        asked = _answers(screen, f"**/auth/passkeys/sign-in/{step}", answer)
        screen.evaluate("() => _passkeySignIn({ conditional: false })")
        expect(screen.locator("#login-error"), name).to_have_text(_words(said, PASSKEY))
        assert len(asked) == 1, name
    # The browser's own offer on the username field says nothing until a passkey is picked there; then as the button.
    asked = _answers(screen, f"**/auth/passkeys/sign-in/{step}", None)
    screen.evaluate("""() => {
        const e = document.getElementById('login-error'); e.textContent = ''; e.style.display = 'none';
        return _passkeySignIn({ conditional: true }); }""")
    assert len(asked) == 1
    expect(screen.locator("#login-error")).to_have_text("" if step == "options" else NOTHING + PASSKEY)


@pytest.mark.ui
@pytest.mark.parametrize("step", ["options", "verify"])
def test_a_passkey_after_the_password_is_called_refused_by_the_vault_alone(screen: Page, step):
    screen.evaluate(GIVES_A_PASSKEY)
    _answers(screen, "**/auth/login", {"status": 200, "json": {
        "second_factor_required": True, "pre_auth_token": "stand-in", "methods": ["passkey"]}})
    screen.fill("#username", "somebody")
    screen.fill("#password", "not-looked-at-1")
    screen.click("#login-submit")
    _answers(screen, "**/auth/second-factor/passkey/options", OPTIONS)
    button = screen.get_by_role("button", name="Use a passkey")
    for name, (answer, said) in ANSWERS.items():
        asked = _answers(screen, f"**/auth/second-factor/passkey/{step}", answer)
        button.click()
        expect(screen.locator("#login-second-factor .alert-error"), name).to_have_text(_words(said, PASSKEY))
        expect(button, name).to_be_enabled()
        assert len(asked) == 1, name
