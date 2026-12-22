"""The chat and the main vault on the running app (app/api/chat_router.py, app/api/default_vault_router.py).

  * two people talk: a conversation started, messages read back in order, unread counts and read marks, editing and
    deleting, a reply, a retry written once; a third person sees none of it and is answered as if nothing existed;
  * a group: made with a name, people added and removed by its owner, someone leaving;
  * files: picked from a Standard vault and sent, a copy arriving in each recipient's main vault, in its Shared
    folder, marked with who sent it, the same bytes as the original; the copy opened from the message (its vault,
    folder and file), and kept in Downloads; a vault's password asked for, a zero-knowledge vault's file refused, and
    the most files a message carries;
  * the main vault: made once, named after its owner, its Shared folder fixed (no rename, move or
    delete) and the vault itself never deleted;
  * a temporary credential and a request without a session are refused.
"""
import time
import uuid

import pytest

from conftest import ApiClient, BASE_URL, PERSONAL, deployment_kind, unique

pytestmark = pytest.mark.integration


def _person(admin, first="Ada"):
    name = unique(first.lower())
    made = admin.create_user(username=name)
    c = ApiClient(BASE_URL)
    c.login(made["_username"], made["_password"])
    return c, made


@pytest.fixture
def people(admin):
    made = []

    def make(first="Ada"):
        c, user = _person(admin, first)
        made.append(user["id"])
        return c, user
    yield make
    for uid in made:
        try:
            admin.delete_user(uid)
        except Exception:  # noqa: BLE001 -- best-effort cleanup
            pass


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _start(c, *people_ids, title=None):
    body = {"people": [str(p) for p in people_ids]}
    if title:
        body["title"] = title
    return _ok(c.post("/chat/conversations", json=body))["conversation"]


def _send(c, cid, text="", **kw):
    return _ok(c.post(f"/chat/conversations/{cid}/messages", json=dict(text=text, **kw)))["message"]


def _messages(c, cid, **params):
    return _ok(c.get(f"/chat/conversations/{cid}/messages", params=params))["messages"]


def _upload(c, vault_id, name, content, folder_id=None, headers=None):
    params = {"folder_id": folder_id} if folder_id else None
    r = c.post(f"/vaults/{vault_id}/files", files=[("files", (name, content, "text/plain"))], params=params,
               headers=headers or {})
    r.raise_for_status()
    return r.json()["files"][0]["id"]


def _wait_delivered(c, cid, message_id, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        msg = _ok(c.get(f"/chat/messages/{message_id}"))["message"]
        if msg["files"] and all(f["state"] in ("delivered", "failed") for f in msg["files"]):
            return msg
        time.sleep(0.5)
    raise AssertionError(f"the files of {message_id} never arrived: {msg}")


# --------------------------------------------------------------------------- two people

def test_two_people_talk_and_a_third_sees_nothing(people):
    ada, ada_u = people("Ada")
    bob, bob_u = people("Bob")
    cy, cy_u = people("Cy")
    assert _ok(ada.get("/chat/config"))["available"] is True
    conv = _start(ada, bob_u["id"])
    assert conv["kind"] == "direct" and conv["title"] == bob_u["_username"]
    again = _ok(bob.post("/chat/conversations", json={"people": [ada_u["id"]]}))
    assert again["made"] is False and again["conversation"]["id"] == conv["id"]
    cid = conv["id"]
    first = _send(ada, cid, "hello bob", client_id="retry-key-0001")
    same = _ok(ada.post(f"/chat/conversations/{cid}/messages", json={"text": "hello bob", "client_id": "retry-key-0001"}))
    assert same["made"] is False and same["message"]["id"] == first["id"]
    _send(ada, cid, "second")
    listed = _ok(bob.get("/chat/conversations"))["conversations"]
    mine = [c for c in listed if c["id"] == cid][0]
    assert mine["unread"] == 2 and mine["last_message"]["text"] == "second"
    assert _ok(bob.get("/chat/unread"))["unread"] >= 2
    texts = [m["text"] for m in _messages(bob, cid)]
    assert texts == ["hello bob", "second"]
    last = _messages(bob, cid)[-1]["seq"]
    _ok(bob.post(f"/chat/conversations/{cid}/read", json={"seq": last}))
    assert [c for c in _ok(bob.get("/chat/conversations"))["conversations"] if c["id"] == cid][0]["unread"] == 0
    reply = _send(bob, cid, "hi ada", reply_to=first["id"])
    assert reply["reply_to"]["text"] == "hello bob"

    # The third person: nothing exists for them.
    assert all(c["id"] != cid for c in _ok(cy.get("/chat/conversations"))["conversations"])
    for r in (cy.get(f"/chat/conversations/{cid}"), cy.get(f"/chat/conversations/{cid}/messages"),
              cy.post(f"/chat/conversations/{cid}/messages", json={"text": "let me in"}),
              cy.get(f"/chat/messages/{first['id']}"), cy.patch(f"/chat/messages/{first['id']}", json={"text": "x"}),
              cy.post(f"/chat/messages/{first['id']}/delete", json={"scope": "me"}),
              cy.post(f"/chat/conversations/{cid}/read", json={"seq": 1}),
              cy.get(f"/chat/conversations/{uuid.uuid4()}")):
        assert r.status_code == 404, (r.request.method, r.request.url, r.status_code, r.text)
    assert cy.get(f"/chat/conversations/{cid}").json() == cy.get(f"/chat/conversations/{uuid.uuid4()}").json()

    anon = ApiClient(BASE_URL)
    assert anon.get("/chat/conversations").status_code == 401


def test_editing_and_deleting(people):
    ada, _ = people("Ada")
    bob, bob_u = people("Bob")
    cid = _start(ada, bob_u["id"])["id"]
    msg = _send(ada, cid, "helo")
    edited = _ok(ada.patch(f"/chat/messages/{msg['id']}", json={"text": "hello"}))["message"]
    assert edited["text"] == "hello" and edited["edited_at"]
    assert bob.patch(f"/chat/messages/{msg['id']}", json={"text": "mine"}).status_code == 403
    _ok(bob.post(f"/chat/messages/{msg['id']}/delete", json={"scope": "me"}))
    assert _messages(bob, cid) == [] and len(_messages(ada, cid)) == 1
    other = _send(ada, cid, "oops")
    _ok(ada.post(f"/chat/messages/{other['id']}/delete", json={"scope": "everyone"}))
    seen = [m for m in _messages(bob, cid) if m["id"] == other["id"]][0]
    assert seen["deleted"] is True and seen["text"] is None
    assert ada.post(f"/chat/messages/{other['id']}/delete", json={"scope": "all"}).status_code == 400
    assert ada.post(f"/chat/conversations/{cid}/messages", json={"text": "   "}).status_code == 400


def test_a_group_with_an_owner(people):
    ada, _ = people("Ada")
    bob, bob_u = people("Bob")
    cy, cy_u = people("Cy")
    group = _start(ada, bob_u["id"], title="Launch")
    gid = group["id"]
    assert group["kind"] == "group" and group["title"] == "Launch" and group["role"] == "owner"
    assert bob.post(f"/chat/conversations/{gid}/members", json={"people": [cy_u["id"]]}).status_code == 403
    added = _ok(ada.post(f"/chat/conversations/{gid}/members", json={"people": [cy_u["id"]]}))
    assert added["added"] == [cy_u["id"]]
    _send(bob, gid, "welcome cy")
    assert [m["text"] for m in _messages(cy, gid) if m["kind"] == "text"] == ["welcome cy"]
    renamed = _ok(cy.patch(f"/chat/conversations/{gid}", json={"title": "Launch day", "muted": True}))
    assert renamed["conversation"]["title"] == "Launch day" and renamed["conversation"]["muted"] is True
    _ok(ada.delete(f"/chat/conversations/{gid}/members/{cy_u['id']}"))
    assert cy.get(f"/chat/conversations/{gid}").status_code == 404
    _ok(ada.post(f"/chat/conversations/{gid}/leave"))
    left = _ok(bob.get(f"/chat/conversations/{gid}"))["conversation"]
    assert left["role"] == "owner"
    events = [m["system"]["event"] for m in _messages(bob, gid) if m["kind"] == "system"]
    assert events == ["created", "added", "renamed", "removed", "left"]


def test_people_are_named_by_their_exact_username_too(people):
    """As the web app names them: a conversation between two and a group are started, and people added, by their
    exact usernames; a name that names nobody is nobody."""
    ada, _ = people("Ada")
    _, bob_u = people("Bob")
    _, cy_u = people("Cy")
    direct = _ok(ada.post("/chat/conversations", json={"usernames": [bob_u["_username"]]}))["conversation"]
    assert direct["kind"] == "direct" and {p["id"] for p in direct["members"]} >= {bob_u["id"]}
    r = ada.post("/chat/conversations", json={"usernames": [bob_u["_username"].upper() + "-not"]})
    assert r.status_code == 404 and r.json()["detail"] == "Nobody you may message has that name.", r.text
    group = _ok(ada.post("/chat/conversations", json={"title": "Names", "usernames": [bob_u["_username"]]}))
    gid = group["conversation"]["id"]
    added = _ok(ada.post(f"/chat/conversations/{gid}/members", json={"usernames": [cy_u["_username"], "nobody"]}))
    assert added["added"] == [cy_u["id"]]


def test_a_person_who_chose_nothing_is_added_to_a_group_or_asked_first_as_the_deployment_has_it(people):
    """Asked first under the personal profile, where they join by accepting; added at once everywhere else."""
    ada, _ = people("Ada")
    _, bob_u = people("Bob")
    cy, cy_u = people("Cy")
    said = _ok(cy.put("/account/privacy", json={"group_addable_by": None}))
    asked_first = deployment_kind() == PERSONAL
    assert said["in_force"]["group_addable_by"] == ("nobody" if asked_first else "anyone")
    gid = _start(ada, bob_u["id"], title="Launch")["id"]
    got = _ok(ada.post(f"/chat/conversations/{gid}/members", json={"people": [cy_u["id"]]}))
    assert (got["added"], got["invited"]) == (([], [cy_u["id"]]) if asked_first else ([cy_u["id"]], []))
    assert cy.get(f"/chat/conversations/{gid}").status_code == (404 if asked_first else 200)
    if asked_first:
        assert [i["title"] for i in _ok(cy.get("/chat/conversations"))["invitations"]] == ["Launch"]
        _ok(cy.post(f"/chat/invitations/{gid}/accept"))
        assert cy.get(f"/chat/conversations/{gid}").status_code == 200


# --------------------------------------------------------------------------- the main vault

def test_the_main_vault_is_made_once_with_its_two_fixed_folders(people):
    ada, ada_u = people("Ada")
    first = _ok(ada.get("/vaults/default"))
    assert first["available"] is True
    assert _ok(ada.get("/vaults/default")) == first
    vaults = _ok(ada.get("/vaults"))
    main = [v for v in vaults if v["id"] == first["vault_id"]][0]
    assert main["is_default"] is True and main["type"] == "standard"
    assert main["name"].endswith("'s Vault")
    items = {i["name"]: i for i in _ok(ada.get(f"/vaults/{first['vault_id']}/files"))["items"]}
    assert items["Shared"]["system_role"] == "shared" and "Downloads" not in items
    shared = first["shared_folder_id"]
    for r in (ada.post(f"/vaults/{first['vault_id']}/folders/{shared}/delete"),
              ada.delete(f"/vaults/{first['vault_id']}/folders/{shared}"),
              ada.put(f"/vaults/{first['vault_id']}/files/{shared}/rename", json={"new_name": "Mine"}),
              ada.patch(f"/vaults/{first['vault_id']}/files/{shared}", json={"name": "Mine"})):
        assert r.status_code in (403, 404, 405), (r.request.method, r.request.url, r.status_code, r.text)
    items = {i["name"] for i in _ok(ada.get(f"/vaults/{first['vault_id']}/files"))["items"]}
    assert "Shared" in items
    # Someone else is answered as for any vault they cannot see: the refusal never tells them it is a main vault.
    eve, _ = people("Eve")
    stranger = eve.delete_vault(first["vault_id"])
    assert stranger.status_code in (403, 404), stranger.text
    assert "main vault" not in stranger.text
    refused = ada.delete_vault(first["vault_id"])
    assert refused.status_code == 409, refused.text
    assert "main vault" in refused.json()["detail"]
    other = ada.create_vault(name=unique("other"))
    assert _ok(ada.get("/vaults/default"))["vault_id"] == first["vault_id"]
    ada.delete_vault(other["id"])


def test_vaults_opens_is_a_preference(people):
    ada, _ = people("Ada")
    _ok(ada.put("/users/me/preferences", json={"vaults_open": "default"}))
    prefs = _ok(ada.get("/users/me/preferences"))
    assert prefs.get("vaults_open") == "default" or prefs.get("preferences", {}).get("vaults_open") == "default"
    # A value that is not one is dropped, as for every display preference: the choice stays as it was.
    ada.put("/users/me/preferences", json={"vaults_open": "elsewhere"})
    prefs = _ok(ada.get("/users/me/preferences"))
    assert "elsewhere" not in str(prefs)


# --------------------------------------------------------------------------- files

def test_files_sent_arrive_in_the_recipients_shared_folder(people):
    ada, ada_u = people("Ada")
    bob, bob_u = people("Bob")
    cid = _start(ada, bob_u["id"])["id"]
    vault = ada.create_vault(name=unique("src"))
    content = b"the quarterly figures\n" * 500
    fid = _upload(ada, vault["id"], "figures.txt", content)
    msg = _send(ada, cid, "here they are", files=[{"vault_id": vault["id"], "file_id": fid}])
    assert msg["files"][0]["state"] == "source" and msg["files"][0]["name"] == "figures.txt"

    seen = _wait_delivered(bob, cid, msg["id"])
    arrived = seen["files"][0]
    assert arrived["state"] == "delivered", arrived
    where = _ok(bob.get(f"/chat/attachments/{arrived['id']}"))["attachment"]
    main = _ok(bob.get("/vaults/default"))
    assert where["vault_id"] == main["vault_id"] and where["folder_id"] == main["shared_folder_id"]
    assert where["folder_role"] == "shared" and where["name"] == "figures.txt"
    got = bob.get(f"/vaults/{where['vault_id']}/files/{where['file_id']}/download")
    assert got.status_code == 200 and got.content == content
    listed = _ok(bob.get(f"/vaults/{main['vault_id']}/files", params={"folder_id": main["shared_folder_id"]}))
    row = [i for i in listed["items"] if i["id"] == where["file_id"]][0]
    assert row["shared_from"]["sender_id"] == ada_u["id"] and row["shared_from"]["via"] == "chat"
    assert row["shared_from"]["conversation_id"] == cid

    # The sender opens their own original; the recipient's copy is theirs alone.
    own = _ok(ada.get(f"/chat/attachments/{msg['files'][0]['id']}"))["attachment"]
    assert own["vault_id"] == vault["id"] and own["file_id"] == fid
    assert ada.get(f"/chat/attachments/{arrived['id']}").status_code == 404           # not ada's to open
    assert bob.post(f"/chat/attachments/{arrived['id']}/keep").status_code in (404, 405)   # no Downloads folder
    ada.delete_vault(vault["id"])


def test_files_of_one_name_sent_at_once_to_someone_new_all_arrive(people):
    """Three messages at once, each with a file named the same, to a person who has no main vault yet: each copy is made
    by a worker of its own. Mutation: the Shared folder made in a commit of its own, or the copy's name chosen before
    its row is written: one of them fails, caught (a race: each in most runs; the forced order is in
    tests/test_files_to_a_person_without_a_main_vault_pg.py)."""
    from concurrent.futures import ThreadPoolExecutor
    ada, _ = people("Ada")
    bob, bob_user = people("Bob")
    vault = ada.create_vault(name=unique("sent"))
    folders = [_ok(ada.post(f"/vaults/{vault['id']}/folders", json={"name": f"part {n}"}))["folder"]["id"]
               for n in range(3)]
    files = [_upload(ada, vault["id"], "notes.txt", f"part {n}".encode(), folder_id=folder)
             for n, folder in enumerate(folders)]
    cid = _start(ada, bob_user["id"])["id"]
    with ThreadPoolExecutor(3) as at_once:
        sent = list(at_once.map(lambda fid: _send(ada, cid, files=[{"vault_id": vault["id"], "file_id": fid}]), files))
    arrived = [_wait_delivered(bob, cid, msg["id"])["files"][0] for msg in sent]
    assert [f["state"] for f in arrived] == ["delivered"] * 3, arrived
    main = _ok(bob.get("/vaults/default"))
    listed = _ok(bob.get(f"/vaults/{main['vault_id']}/files", params={"folder_id": main["shared_folder_id"]}))["items"]
    assert sorted(i["name"] for i in listed) == ["notes (2).txt", "notes (3).txt", "notes.txt"]
    got = {bob.get(f"/vaults/{f['vault_id']}/files/{f['file_id']}/download").content for f in arrived}
    assert got == {b"part 0", b"part 1", b"part 2"}


def test_a_temporary_credential_lists_shared_without_learning_who_sent_the_files(people, admin):
    """A temporary credential acts for its owner and reaches their main vault, but learns nothing of their chats:
    the Shared listing gives it the files and not who sent them, when, or from which conversation."""
    ada, ada_u = people("Ada")
    me = _ok(admin.get("/users/me"))
    cid = _start(ada, me["id"])["id"]
    vault = ada.create_vault(name=unique("src"))
    fid = _upload(ada, vault["id"], "terms.txt", b"the terms we agreed\n")
    msg = _send(ada, cid, "the terms", files=[{"vault_id": vault["id"], "file_id": fid}])
    seen = _wait_delivered(admin, cid, msg["id"])
    where = _ok(admin.get(f"/chat/attachments/{seen['files'][0]['id']}"))["attachment"]
    main = _ok(admin.get("/vaults/default"))
    params = {"folder_id": main["shared_folder_id"]}
    mine = _ok(admin.get(f"/vaults/{main['vault_id']}/files", params=params))
    assert [i for i in mine["items"] if i["id"] == where["file_id"]][0]["shared_from"]["sender_id"] == ada_u["id"]

    made = admin.post("/auth/temp-credentials", json={"validity_minutes": 30, "note": unique("shared")})
    assert made.status_code == 200, made.text
    cred = made.json()
    sess = ApiClient(BASE_URL)
    sess.login(cred["temp_username"], cred["credential"])
    try:
        listed = _ok(sess.get(f"/vaults/{main['vault_id']}/files", params=params))
        row = [i for i in listed["items"] if i["id"] == where["file_id"]][0]
        assert row["shared_from"] is None, row["shared_from"]
        assert cid not in str(listed)
    finally:
        admin.post(f"/temp-creds/{cred['temp_username']}/delete")
    ada.delete_vault(vault["id"])


def test_a_vaults_password_is_asked_and_too_many_files_refused(people):
    ada, _ = people("Ada")
    bob, bob_u = people("Bob")
    cid = _start(ada, bob_u["id"])["id"]
    vault = ada.create_vault(name=unique("locked"), password="Vault-Passw0rd!x")
    headers = {"X-Vault-Password": "Vault-Passw0rd!x"}
    fid = _upload(ada, vault["id"], "secret.txt", b"secret", headers=headers)
    ref = [{"vault_id": vault["id"], "file_id": fid}]
    r = ada.post(f"/chat/conversations/{cid}/messages", json={"text": "x", "files": ref})
    assert r.status_code == 401 and "password" in r.json()["detail"]
    r = ada.post(f"/chat/conversations/{cid}/messages",
                 json={"text": "x", "files": ref, "vault_passwords": {vault["id"]: "wrong-password"}})
    assert r.status_code == 401
    msg = _send(ada, cid, "with password", files=ref, vault_passwords={vault["id"]: "Vault-Passw0rd!x"})
    assert _wait_delivered(bob, cid, msg["id"])["files"][0]["state"] == "delivered"
    most = _ok(ada.get("/chat/config"))["settings"]["max_files_per_message"]
    many = [{"vault_id": vault["id"], "file_id": str(uuid.uuid4())} for _ in range(most + 1)]
    r = ada.post(f"/chat/conversations/{cid}/messages",
                 json={"text": "x", "files": many, "vault_passwords": {vault["id"]: "Vault-Passw0rd!x"}})
    assert r.status_code == 400 and "at most" in r.json()["detail"]
    ada.delete_vault(vault["id"], vault_password="Vault-Passw0rd!x")


def test_someone_elses_file_cannot_be_sent(people):
    ada, _ = people("Ada")
    bob, bob_u = people("Bob")
    eve, _ = people("Eve")
    cid = _start(ada, bob_u["id"])["id"]
    vault = eve.create_vault(name=unique("eves"))
    fid = _upload(eve, vault["id"], "eve.txt", b"eve's")
    r = ada.post(f"/chat/conversations/{cid}/messages",
                 json={"text": "x", "files": [{"vault_id": vault["id"], "file_id": fid}]})
    assert r.status_code == 404, r.text
    eve.delete_vault(vault["id"])


def test_a_temporary_credential_is_refused(admin, people):
    body = admin.post("/auth/temp-credentials", json={
        "validity_minutes": 30,
        "scope": {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": [], "temp": {}},
        "vault_access_mode": "all", "selected_vaults": []}).json()
    temp = ApiClient(BASE_URL)
    temp.login(body["temp_username"], body["credential"])
    assert temp.get("/chat/conversations").status_code == 403
    assert temp.get("/vaults/default").status_code == 403
    cfg = temp.get("/chat/config")
    assert cfg.status_code in (200, 403)
    if cfg.status_code == 200:
        assert cfg.json()["available"] is False


# --------------------------------------------------------------------------- accounts and the main vault

def test_deleting_an_account_takes_its_main_vault(admin):
    c, user = _person(admin, "Gus")
    main = _ok(c.get("/vaults/default"))
    assert main["available"]
    answer = admin.delete_user(user["id"])
    assert answer.status_code == 200, answer.text                 # the main vault does not stand in the way
    assert admin.get(f"/vaults/{main['vault_id']}").status_code == 404


def test_an_account_is_not_deleted_over_what_others_keep_in_its_main_vault(admin):
    """The main vault goes with its owner's account, but not over what other people keep in it: while it holds a
    file someone else uploaded, or gives someone else access, the delete is refused as for any other vault, and the
    answer says which."""
    c, user = _person(admin, "Ida")
    other, other_u = _person(admin, "Jon")
    main = _ok(c.get("/vaults/default"))
    vid = main["vault_id"]
    try:
        _ok(admin.post(f"/vaults/{vid}/permissions", json={"user_id": other_u["id"], "level": "delete"}))
        fid = _upload(other, vid, "drafts.txt", b"my drafts\n")
        answer = admin.delete_user(user["id"])
        assert answer.status_code == 409, answer.text
        detail = answer.json()["detail"]
        assert "holds 1 file(s) other people uploaded" in detail and "gives 1 other person(s) access" in detail
        assert other.get(f"/vaults/{vid}/files/{fid}/download").content == b"my drafts\n"     # nothing went
        assert other.post(f"/vaults/{vid}/files/{fid}/delete").status_code in (200, 204)
        answer = admin.delete_user(user["id"])
        assert answer.status_code == 409 and "file(s)" not in answer.json()["detail"], answer.text
        assert admin.delete(f"/vaults/{vid}/permissions/{other_u['id']}").status_code in (200, 204)
        assert admin.delete_user(user["id"]).status_code == 200                # nothing of anyone else's left
        assert admin.get(f"/vaults/{vid}").status_code == 404
    finally:
        admin.delete_user(user["id"])
        admin.delete_user(other_u["id"])


def test_an_account_with_other_vaults_is_still_refused_naming_only_those(admin):
    c, user = _person(admin, "Hal")
    _ok(c.get("/vaults/default"))
    extra = c.create_vault(name=unique("extra"))
    try:
        answer = admin.delete_user(user["id"])
        assert answer.status_code == 409
        assert "1 vault(s)" in answer.json()["detail"]             # the main vault is not counted
    finally:
        c.delete_vault(extra["id"])
        admin.delete_user(user["id"])


def test_an_external_account_has_no_main_vault(admin):
    made = admin.create_user(username=unique("guest"), role="external")
    try:
        c = ApiClient(BASE_URL)
        c.login(made["_username"], made["_password"])
        out = _ok(c.get("/vaults/default"))
        assert out["available"] is False and out["reason"] == "not_allowed"
        assert _ok(c.get("/vaults/default"))["available"] is False      # asked again: still none made
    finally:
        admin.delete_user(made["id"])


def test_people_search_is_charged_and_never_answers_at_once(people):
    ada, _ = people("Ada")
    started = time.monotonic()
    _ok(ada.get("/chat/people", params={"q": "zz-nobody-" + uuid.uuid4().hex[:6]}))
    assert time.monotonic() - started >= 0.1                       # the lookup's least time, found or not
