"""The Compliance page names whom a case is about, whatever it covers: vaults, chats or calendars.

The list showed the owners of the vaults only, so the row of a case about a calendar named nobody. Its page had an empty
table of vaults, and the question at Approve spoke of files that there were none of. The page's own code runs here under
Node (test_page_follows_its_notice.py's page); test_cases.py and test_case_events.py hold what the server answers."""
import pytest

from test_page_follows_its_notice import _page

pytestmark = pytest.mark.unit

CASE = r"""
const person = (name) => ({ user_id: 'u-' + name, username: name });
const vault = (owner) => ({ vault_id: 'v-' + owner, owner, type: 'standard', covers: 'whole', exists: true });
const kase = Object.assign({ id: 'k1', number: null, status: 'pending', effective_status: 'pending', version: 1,
    auditor: 'leda', requested_at: '2027-01-01T09:00:00Z', purpose: 'internal_investigation', access_days: 7,
    legal_basis: 'legal_obligation', you_may_approve: true, chats: false, calendars: false, vaults: [],
    you_may: { approve: { may: true } } }, COVERS);
"""
CALENDAR = "{ calendars: true, calendars_of: [person('samuel')] }"
CHATS = "{ chats: true, chats_of: { people: [person('olga'), person('otto')], rooms: [] } }"
ALL = ("{ vaults: [vault('mara'), vault('priya')], calendars: true, calendars_of: [person('samuel')], chats: true,"
       " chats_of: { people: [person('olga')], rooms: [] } }")


@pytest.mark.parametrize("covers,about,vaults,told,question", [
    (CALENDAR, "The calendar of samuel", 0, "People told",
     "The people it is about are told at once, and the auditor can read the calendar of samuel."),
    (CHATS, "The chats of olga and otto", 0, "People told",
     "The people it is about are told at once, and the auditor can read the chats of olga and otto."),
    ("{ vaults: [vault('mara')] }", "mara", 1, "Owners told",
     "The owners are told at once, and the auditor can open the files in 1 vault of mara."),
    (ALL, "mara, priya, and the chats of olga, and the calendar of samuel", 1, "People told",
     "The people it is about are told at once, and the auditor can open the files in 2 vaults of mara, priya, and can "
     "read the chats of olga, and the calendar of samuel."),
], ids=["a calendar", "chats", "a vault", "all three"])
def test_the_list_the_case_and_the_question_at_approve_name_what_there_is(covers, about, vaults, told,
                                                                                     question):
    """Mutations: the list names owners of vaults only, the table of vaults is drawn for a case of a calendar alone, the
    question always speaks of files, and only the owners are told where a case covers somebody's chats too: each
    caught."""
    got = _page(CASE.replace("COVERS", covers) + r"""
signIn('admin');
answers['/compliance/cases'].cases = [kase];
answers['/compliance/cases/k1'] = kase;
open('compliance');
await initCompliance(); await pass(0);
const row = rows('cmp-root', '.cmp-case-row')[0];
const cells = [...row.children];
out.about = cells.find((c) => c.dataset.label === 'About').textContent;
out.heads = rows('cmp-root', 'th').map((h) => h.textContent).slice(0, 5);
row.click(); await pass(0);
out.vaults = rows('cmp-root', '.cmp-vaults').length;
global.showConfirm = async (text) => { out.question = text; return false; };
rows('cmp-root', '.cmp-approve')[0].click(); await pass(0);
Object.assign(kase, { owners_told: { at: '2027-01-01T10:00:00Z', email: 'sent' } });
open('compliance');
await initCompliance(); await pass(0);
rows('cmp-root', '.cmp-case-row')[0].click(); await pass(0);
out.told = rows('cmp-root', '.cmp-told')[0].textContent.split(' ').slice(0, 2).join(' ');
""")
    assert got == {"about": about, "heads": ["Case", "Status", "Auditor", "About", "Vaults"], "vaults": vaults,
                   "told": told, "question": "Approve case access as described? " + question}
