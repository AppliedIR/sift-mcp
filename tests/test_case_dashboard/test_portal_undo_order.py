"""An undo the page shows is the undo on disk.

The page's own functions run in node, with the fetches and the save timer
driven by the test. Every POST and DELETE the page sends is recorded in send
order, with how the test answered it, and then applied in that order to a
scratch case through the portal's real routes. A request the test answered as
a server failure (a 500) is not applied. A 200, a 400 or a 404 must be what
the server says for it at that point, or the row itself models something the
server can't do.
The examiner's staged set on disk then has to equal the page's.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest
from case_dashboard.routes import _MAX_DELTA_SIZE, delete_delta_item
from starlette.requests import Request

from .conftest import entry
from .test_portal_refresh_race import PAGE, _fn, _state, _unload

HARNESS = r"""
const vm = require('vm');
const noop = function() { return noop; };
const pending = [];   // [url, opts, resolve, reject, index in sent]
const timers = [];    // [fn]
const sent = [];      // every POST and DELETE, in send order
const statuses = [];
const said = [];      // the text shown with each status that has one
const toasts = [];
const snap = {};
let maxOut = 0;       // POSTs and DELETEs out at once
const unloadHandlers = [];
function record(url, opts, answer) {
  sent.push({ url, method: opts.method, body: opts.body ? JSON.parse(opts.body) : null,
              keepalive: !!opts.keepalive, answer });
  return sent.length - 1;
}
function overQuota(opts) {   // a browser refuses a keepalive body over 64 KiB at send
  return !!opts.keepalive && !!opts.body && Buffer.byteLength(opts.body) > 65536;
}
const base = {
  console, JSON, Math, Date, Promise, Set, Object, Array, String, Error, encodeURIComponent,
  isLoading: false, batchSelected: new Set(), batchTimelineSelected: new Set(),
  previousFindingIds: new Set(), VHIR_SIGN: { isOpen: () => false },
  document: { getElementById: () => ({ style: {}, classList: { add: noop, remove: noop } }),
              querySelectorAll: () => [] },
  setSaveStatus: (s, text) => { statuses.push(s); if (text !== undefined) said.push(text); },
  showToast: (msg) => { toasts.push(msg); },
  window: { addEventListener: (ev, fn) => { if (ev === 'beforeunload') unloadHandlers.push(fn); } },
  API_BASE: '', apiHeaders: () => ({}),
  fetch: (url, opts) => { record(url, opts, overQuota(opts) ? 'refused' : 'sent'); },
  setTimeout: (fn) => { timers.push(fn); return timers.length; },
  clearTimeout: (n) => { if (n) timers[n - 1] = null; },
  apiFetch: (url, opts) => new Promise((resolve, reject) => {
    if (opts && overQuota(opts)) {
      record(url, opts, 'refused'); reject(new TypeError('Failed to fetch')); return;
    }
    const n = opts && opts.method ? record(url, opts, 'sent') : -1;
    pending.push([url, opts, resolve, reject, n]);
    maxOut = Math.max(maxOut, pending.filter(p => p[1] && p[1].method).length);
  }),
};
const ctx = vm.createContext(new Proxy(base, {
  has: () => true,
  get: (t, k) => (k in t ? t[k] : (typeof k === 'string' ? noop : undefined)),
  set: (t, k, v) => { t[k] = v; return true; },
}));
vm.runInContext(SOURCE + `
var T = {
  get delta() { return delta; },
  set selectedId(v) { selectedId = v; },
  loadAll, setDeltaEntry, doSkip, doTimelineSkip,
};`, ctx);
const T = ctx.T;
const SERVER = { version: 1, case_id: 'C-1', items: [] };
function answer(url) {   // a GET's answer: the server's copy, as JSON brings it
  const body = { '/api/findings': [{ id: 'F-1' }, { id: 'F-2' }], '/api/delta': SERVER,
                 '/api/timeline': [{ id: 'T-1' }, { id: 'T-2' }],
                 '/api/case': { case_id: 'C-1', signing: { examiner: 'steve' } } }[url] || [];
  return JSON.parse(JSON.stringify(body));
}
async function settle() { for (let i = 0; i < 20; i++) await Promise.resolve(); }
function take(method) {   // the oldest request of this method that is out
  const i = pending.findIndex(p => p[1] && p[1].method === method);
  if (i < 0) throw new Error('no ' + method + ' is out');
  return pending.splice(i, 1)[0];
}
async function ok(p) { if (p[4] >= 0) sent[p[4]].answer = 200; p[2](p[4] >= 0 ? {} : answer(p[0])); await settle(); }
async function fail(p, status, error) {   // error: the server's text, if it gives one
  sent[p[4]].answer = status;
  const e = new Error(error || (status === 404 ? 'Item not found in delta' : 'Internal Server Error'));
  e.status = status;
  p[3](e); await settle();
}
async function answerAll() { while (pending.length) await ok(pending.shift()); }
async function answerGets() {
  for (let p; (p = pending.find(q => !(q[1] && q[1].method))); ) { pending.splice(pending.indexOf(p), 1); await ok(p); }
}
function unload() { for (const f of unloadHandlers) f(); }   // the page closes
async function fire() {
  const fns = timers.splice(0).filter(Boolean);
  for (const f of fns) { f(); await settle(); }
}
function own() { return T.delta.items.filter(i => i.staged_by === 'steve').map(i => [i.id, i.action]); }
function F(id, action) { return { id, type: 'finding', action: action || 'approve' }; }
function TL(id) { return { id, type: 'timeline', action: 'approve' }; }
"""

START = """
// the page as it opened: this load sets caseMeta, as in production
T.loadAll(); await settle(); await answerAll();
"""


def _run(steps: str, start: str = START) -> dict:
    """start="": the steps open the page themselves, with the server's items."""
    node = shutil.which("node") or pytest.skip("node isn't installed")
    source = _state() + "".join(
        _fn(n) for n in ("me", "isOwn", "getDeltaEntry", "noteVersion", "setDeltaEntry",
                         "removeDeltaEntry", "loadAll", "scheduleSave",
                         "deltaForSave", "saveDelta", "doSkip", "doTimelineSkip",
                         "noteRemoved", "isClean", "undoReview",
                         "sendUndo") if f"function {n}(" in PAGE
    ) + _unload()  # fmt: skip
    script = (
        f"const SOURCE = {json.dumps(source)};\n" + HARNESS
        + "(async () => {\n" + start + steps
        + "\nprocess.stdout.write(JSON.stringify({sent, own: own(), delta: T.delta.items,"
        + " statuses, said, toasts, snap, maxOut}));\n})();"
    )  # fmt: skip
    out = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.fixture
def case(portal):
    portal.write("findings.json", [])
    return portal


def _apply(case, sent: list, order=None) -> list:
    """The page's requests, applied in send order (or in `order`, indexes into
    `sent`: the order they reach the server) through the real routes; returns
    the examiner's staged (id, action) pairs on disk."""
    for n in range(len(sent)) if order is None else order:
        r = sent[n]
        if r["answer"] not in ("sent", 200, 400, 404):
            continue  # the server failed it: nothing was applied
        if r["method"] == "POST":
            res = case.post(r["url"], r["body"])
        elif r["body"] is not None:
            res = case.client.request(
                "DELETE", r["url"], json=r["body"], headers={"x-examiner": "steve"}
            )
        else:
            res = case.client.delete(r["url"], headers={"x-examiner": "steve"})
        if r["answer"] != "sent":
            assert res.status_code == r["answer"], (n, r, res.status_code)
    on_disk = (case.read("pending-reviews.json") or {}).get("items", [])
    return sorted(
        [e["id"], e["action"]] for e in on_disk if e.get("staged_by") == "steve"
    )


def _check(case, steps: str) -> tuple[dict, list]:
    out = _run(steps)
    return out, _apply(case, out["sent"])


def _posts(out) -> list:
    return [r["body"] for r in out["sent"] if r["method"] == "POST"]


def test_two_undos_a_second_apart_leave_neither_staged(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1')); T.setDeltaEntry(F('F-2'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle(); await answerAll();   // undo A, answered
T.selectedId = 'F-2'; T.doSkip(); await settle();    // undo B: its DELETE is held
await fire();                                        // undo A's save timer fires
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == [] and disk == []


def test_two_timeline_undos_a_second_apart_leave_neither_staged(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(TL('T-1')); T.setDeltaEntry(TL('T-2'));
await fire(); await answerAll();                     // staged and saved
T.doTimelineSkip('T-1'); await settle(); await answerAll();
T.doTimelineSkip('T-2'); await settle();             // its DELETE is held
await fire();
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == [] and disk == []


def test_an_undo_the_server_fails_puts_the_review_back_and_says_so(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is held
await fire();
await fail(take('DELETE'), 500);
snap.status = statuses[statuses.length - 1];
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == [["F-1", "approve"]] and disk == [["F-1", "approve"]]
    assert out["snap"]["status"] == "error"
    assert "Review undone" not in out["toasts"]


def test_one_undo_with_nothing_else_out_is_undone_on_disk(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle(); await answerAll();
await fire(); await answerAll();
""",
    )
    assert out["own"] == [] and disk == []
    assert "Review undone" in out["toasts"]


def test_a_refresh_while_an_undo_is_out_never_brings_the_review_back(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
SERVER.items = [{ id: 'F-1', type: 'finding', action: 'approve', staged_by: 'steve' }];
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is held
snap.afterUndo = own();
T.loadAll(); await settle(); await answerGets();     // the refresh reads the copy before it
snap.afterRefresh = own();
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["snap"]["afterUndo"] == [] and out["snap"]["afterRefresh"] == []
    assert out["own"] == [] and disk == []


def test_an_undo_of_a_decision_not_yet_saved_stays_undone(case):
    """Pressed and undone inside the 1 s save wait: the server never had it, so
    its DELETE is a 404, which is a finished undo."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
T.selectedId = 'F-1'; T.doSkip(); await settle();
await fail(take('DELETE'), 404);
await fire(); await answerAll();
""",
    )
    assert out["own"] == [] and disk == []
    assert _posts(out)[-1]["items"] == []
    assert out["statuses"][-1] == "saved"


def test_an_undo_while_a_save_naming_it_is_out_is_undone_on_disk(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1')); await fire();             // its save is out, naming F-1
T.selectedId = 'F-1'; T.doSkip(); await settle();
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == [] and disk == []


def test_a_decision_made_again_while_its_undo_fails_stands(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is held
T.setDeltaEntry(F('F-1', 'reject'));                 // decided again meanwhile
await fire();
await fail(take('DELETE'), 500);
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == [["F-1", "reject"]] and disk == [["F-1", "reject"]]


def test_closing_the_page_with_an_undo_waiting_sends_its_delete(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
T.setDeltaEntry(F('F-2')); await fire();             // a save naming both is out
T.selectedId = 'F-1'; T.doSkip(); await settle();
unload();
""",
    )
    gone = [(r["method"], r["url"]) for r in out["sent"] if r["keepalive"]]
    assert ("DELETE", "/api/delta/F-1") in gone
    assert out["own"] == [["F-2", "approve"]] and disk == [["F-2", "approve"]]


def test_moving_on_while_an_undo_is_out_undoes_the_one_pressed(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1')); T.setDeltaEntry(F('F-2'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // F-1's DELETE is out
T.selectedId = 'F-2';                                // the examiner moves on
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == [["F-2", "approve"]] and disk == [["F-2", "approve"]]


def test_two_undos_pressed_together_go_one_at_a_time_and_both_stay_undone(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1')); T.setDeltaEntry(F('F-2'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // F-1's DELETE is out
T.selectedId = 'F-2'; T.doSkip(); await settle();    // F-2's waits for it
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["maxOut"] == 1
    assert out["own"] == [] and disk == []
    assert out["toasts"].count("Review undone") == 2


def test_a_timeline_undo_the_server_fails_puts_it_back_and_says_so(case):
    out, disk = _check(
        case,
        """
T.setDeltaEntry(TL('T-1'));
await fire(); await answerAll();                     // staged and saved
T.doTimelineSkip('T-1'); await settle();             // its DELETE is held
await fail(take('DELETE'), 500);
snap.status = statuses[statuses.length - 1];
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == [["T-1", "approve"]] and disk == [["T-1", "approve"]]
    assert out["snap"]["status"] == "error"
    assert "Review undone" not in out["toasts"]


def test_an_undo_with_nothing_staged_sends_nothing(case):
    out, disk = _check(
        case,
        """
T.selectedId = 'F-1'; T.doSkip(); await settle();
T.doTimelineSkip('T-1'); await settle();
await fire(); await answerAll();
""",
    )
    assert out["sent"] == [] and out["own"] == [] and disk == []


ANSWER = {
    200: "await ok(take('DELETE'));",
    404: "await fail(take('DELETE'), 404);",
    500: "await fail(take('DELETE'), 500);",
}


@pytest.mark.parametrize(
    "first, second, staged, undone",
    [
        (500, 200, [], 1),
        (200, 500, [["F-1", "reject"]], 1),
        (500, 500, [["F-1", "reject"]], 0),
        (200, 404, [], 2),
    ],
)
def test_an_undo_that_fails_with_the_same_review_undone_again_behind_it_stays_off(
    case, first, second, staged, undone
):
    """Undone, decided again, undone again, with each pair of DELETE answers:
    a failed first DELETE never puts the review back while the second is
    queued, and a failed second one puts back the newest decision."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is held
T.setDeltaEntry(F('F-1', 'reject'));                 // decided again
T.doSkip(); await settle();                          // undone again: waits behind it
"""
        + ANSWER[first]
        + ANSWER[second]
        + """
await answerAll(); await fire(); await answerAll();
""",
    )
    assert out["own"] == staged and disk == staged
    assert ("error" in out["statuses"]) == (500 in (first, second))
    assert out["statuses"][-1] == "saved"
    assert out["toasts"].count("Review undone") == undone


def test_closing_the_page_after_an_undo_is_decided_again_sends_the_decision(case):
    """The undo's DELETE waits behind a save; the review is decided again and
    the page closes: no DELETE is sent, and the closing save carries it."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1')); await fire();             // its save is out
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE waits for it
T.setDeltaEntry(F('F-1', 'reject'));                 // decided again
unload();
""",
    )
    assert [r for r in out["sent"] if r["method"] == "DELETE"] == []
    last = _posts(out)[-1]["items"]
    assert [[i["id"], i["action"]] for i in last] == [["F-1", "reject"]]
    assert disk == [["F-1", "reject"]]


CLOSE_OUT = {
    # the browser cancels the DELETE out (no keepalive) as the page closes
    "cancelled": """
for (const p of pending.splice(0)) {
  if (p[4] >= 0 && !sent[p[4]].keepalive) sent[p[4]].answer = 'cancelled';
}
""",
    # it reached the server before the close's POST
    "reached first": "await ok(take('DELETE'));",
    # it reached the server after the close's POST: the reject is stored then,
    # and the DELETE names only the approve
    "reached after": "await fail(take('DELETE'), 404);",
}


@pytest.mark.parametrize("out_one", list(CLOSE_OUT))
def test_a_decision_made_again_while_its_undo_is_out_stands_after_the_close(
    case, out_one
):
    """The undo's DELETE is out; the review is decided again and the page
    closes. The close sends no DELETE for it, and its POST carries the reject.
    Cancelled, the server still holds the approve, which the POST replaces
    with the reject; reached, before or after the POST, the reject stays."""
    out = _run(
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // the approve is saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is out
T.setDeltaEntry(F('F-1', 'reject'));                 // decided again
unload();
"""
        + CLOSE_OUT[out_one]
    )
    [d] = _deletes(out)
    assert not d["keepalive"] and _actions(d) == ["approve"], d
    last = _posts(out)[-1]["items"]
    assert [[i["id"], i["action"]] for i in last] == [["F-1", "reject"]]
    n = out["sent"].index(d)
    rest = [i for i in range(len(out["sent"])) if i != n]
    order = rest + [n] if out_one == "reached after" else None
    assert _apply(case, out["sent"], order=order) == [["F-1", "reject"]]
    assert out["own"] == [["F-1", "reject"]]


def test_a_refused_request_carries_its_status():
    """What the rows' fail() models: the page's own apiFetch, given a 404 with
    the server's error, and a 500 whose body names no error."""
    node = shutil.which("node") or pytest.skip("node isn't installed")
    script = (
        f"const SOURCE = {json.dumps(_fn('apiHeaders') + _fn('apiFetch'))};\n"
        + r"""
const vm = require('vm');
const answers = [
  { ok: false, status: 404, statusText: 'Not Found',
    json: async () => ({ error: 'Item not found in delta' }) },
  { ok: false, status: 500, statusText: 'Internal Server Error',
    json: async () => ({}) },
];
const ctx = vm.createContext({ AbortController, setTimeout, clearTimeout, token: null,
  API_BASE: '', fetch: async () => answers.shift() });
vm.runInContext(SOURCE, ctx);
(async () => {
  const got = [];
  for (let i = 0; i < 2; i++) {
    await ctx.apiFetch('/api/delta/F-1', { method: 'DELETE' }).then(
      () => got.push({}), (e) => got.push({ status: e.status, message: e.message }));
  }
  process.stdout.write(JSON.stringify(got));
})();
"""
    )  # fmt: skip
    out = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr
    want = [
        {"status": 404, "message": "Item not found in delta"},
        {"status": 500, "message": "Internal Server Error"},
    ]
    assert json.loads(out.stdout) == want


# -- Rows that hand-set the server's copy, against the real routes

FAILED_SAVE = "await fire(); await fail(take('POST'), 500);"


def test_an_unstage_while_a_save_is_out_is_saved_and_refreshes_again(case):
    """The undo's own save follows, and then the next refresh brings another
    examiner's entry."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-2', 'reject'));
await fire(); await answerAll();                     // staged and saved
T.setDeltaEntry(F('F-1')); await fire();             // F-1's save is out
T.selectedId = 'F-2'; T.doSkip(); await settle();
await answerAll(); await fire(); await answerAll();
SERVER.items = [{ id: 'F-1', type: 'finding', action: 'approve', staged_by: 'steve' },
                { id: 'F-3', type: 'finding', action: 'approve', staged_by: 'ann' }];
T.loadAll(); await settle(); await answerAll();
""",
    )
    assert disk == [["F-1", "approve"]]
    assert sorted(i["id"] for i in out["delta"]) == ["F-1", "F-3"]
    assert out["statuses"][-1] == "saved"


def test_an_undo_refused_404_after_a_failed_save_is_a_finished_undo(case):
    """F-1 and F-3 never saved; F-1 is undone and its DELETE is a 404 (the
    server never had it): the undo stands, and the other change is saved."""
    out, disk = _check(
        case,
        "T.setDeltaEntry(F('F-1')); T.setDeltaEntry(F('F-3', 'reject'));"
        + FAILED_SAVE
        + """
T.selectedId = 'F-1'; T.doSkip(); await settle();
await fail(take('DELETE'), 404);
await fire(); await answerAll();
""",
    )
    assert out["own"] == [["F-3", "reject"]] and disk == [["F-3", "reject"]]
    assert [i["id"] for i in _posts(out)[-1]["items"]] == ["F-3"]
    assert out["statuses"][-1] == "saved"


def test_an_undo_while_its_save_is_out_and_fails_is_saved_after(case):
    """F-1's save is out; it is undone; the save fails, so the server never
    had F-1 and the undo's DELETE is a 404. The status never reads saved until
    the undo's own save succeeds, and later refreshes bring another examiner's
    entry."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1')); await fire();             // F-1's save is out
T.selectedId = 'F-1'; T.doSkip(); await settle();
await fail(take('POST'), 500);                       // the save fails
await fail(take('DELETE'), 404);
T.loadAll(); await settle(); await answerAll();      // a refresh before the retry
await fire(); await answerAll();                     // the undo's save
SERVER.items = [{ id: 'F-2', type: 'finding', action: 'approve', staged_by: 'ann' }];
T.loadAll(); await settle(); await answerAll();
T.loadAll(); await settle(); await answerAll();
""",
    )
    assert "error" in out["statuses"] and "saved" not in out["statuses"][:-1]
    assert out["statuses"][-1] == "saved"
    assert disk == [] and _posts(out)[-1]["items"] == []
    assert [i["id"] for i in out["delta"]] == ["F-2"]


# -- An undo's DELETE names the versions it undoes


def _undo(case, *versions, item_id="F-1"):
    return case.client.request(
        "DELETE",
        f"/api/delta/{item_id}",
        json={"entries": list(versions)},
        headers={"x-examiner": "steve"},
    )


def _staged(case) -> list:
    on_disk = (case.read("pending-reviews.json") or {}).get("items", [])
    return [[e["id"], e["action"], e.get("staged_by")] for e in on_disk]


def test_an_undo_naming_one_version_leaves_a_different_one_staged(case):
    """The examiner's stored decision isn't one the page undid: a 404, and it
    stays."""
    case.stage(entry("F-1", "reject", staged_by="steve"))
    r = _undo(case, entry("F-1"))
    assert r.status_code == 404, r.text
    assert _staged(case) == [["F-1", "reject", "steve"]]


def test_an_undo_with_versions_never_removes_an_unstamped_entry(case):
    case.stage(entry("F-1", staged_by="steve"), entry("F-1"))
    first = _undo(case, entry("F-1"))
    assert first.status_code == 200 and first.json()["remaining"] == 1, first.text
    assert _undo(case, entry("F-1")).status_code == 404
    assert _staged(case) == [["F-1", "approve", None]]


def test_an_undo_naming_any_of_its_versions_removes_the_stored_one(case):
    case.stage(entry("F-1", "reject", staged_by="steve"), entry("F-2", staged_by="ann"))
    r = _undo(case, entry("F-1"), entry("F-1", "reject"))
    assert r.status_code == 200 and r.json()["remaining"] == 1, r.text
    assert _staged(case) == [["F-2", "approve", "ann"]]


def test_an_undo_with_no_body_removes_as_before(case):
    case.stage(entry("F-1", "reject", staged_by="steve"))
    r = case.client.delete("/api/delta/F-1", headers={"x-examiner": "steve"})
    assert r.status_code == 200 and r.json()["remaining"] == 0, r.text
    assert _staged(case) == []


def _case_files(case) -> dict:
    return {
        p.relative_to(case.dir).as_posix(): p.read_bytes()
        for p in sorted(case.dir.rglob("*"))
        if p.is_file()
    }


def test_the_same_undo_sent_twice_changes_nothing_the_second_time(case):
    """As the page's close sends an undo again that already reached the server:
    the second is a 404, and the case's files and the ledger chain are as the
    first left them."""
    case.stage(entry("F-1", staged_by="steve"), entry("F-2", staged_by="ann"))
    assert _undo(case, entry("F-1")).status_code == 200
    before = (_case_files(case), case.chain())
    r = _undo(case, entry("F-1"))
    assert r.status_code == 404, r.text
    assert (_case_files(case), case.chain()) == before
    assert _staged(case) == [["F-2", "approve", "ann"]]


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b"{}",
        b'{"entries": {}}',
        b'{"entries": []}',
        b'{"entries": ["F-1"]}',
        b'{"entries": [{"id": "F-1", "type": "finding", "action": "approve", "x": 1}]}',
        b'{"entries": [{"id": "F-2", "type": "finding", "action": "approve"}]}',
    ],
    ids=[
        "not-json",
        "a-list",
        "no-entries",
        "entries-not-a-list",
        "no-versions",
        "not-an-entry",
        "unknown-field",
        "another-id",
    ],
)
def test_a_malformed_undo_body_is_refused_and_removes_nothing(case, body):
    case.stage(entry("F-1", staged_by="steve"))
    r = case.client.request(
        "DELETE",
        "/api/delta/F-1",
        content=body,
        headers={"x-examiner": "steve", "content-type": "application/json"},
    )
    assert r.status_code == 400, r.text
    assert _staged(case) == [["F-1", "approve", "steve"]]


@pytest.mark.parametrize(
    "size, status, staged",
    [
        (_MAX_DELTA_SIZE, 200, []),
        (_MAX_DELTA_SIZE + 1, 413, [["F-1", "approve", "steve"]]),
    ],
    ids=["at-the-limit", "over-the-limit"],
)
def test_an_undo_body_over_the_size_limit_is_refused_and_removes_nothing(
    case, size, status, staged
):
    """A well-formed body, padded with spaces to `size` bytes: only its size
    differs between the two."""
    case.stage(entry("F-1", staged_by="steve"))
    body = json.dumps({"entries": [entry("F-1")]}).encode()
    body = body[:-1] + b" " * (size - len(body)) + body[-1:]
    assert len(body) == size
    r = case.client.request(
        "DELETE",
        "/api/delta/F-1",
        content=body,
        headers={"x-examiner": "steve", "content-type": "application/json"},
    )
    assert r.status_code == status, r.text
    assert _staged(case) == staged


async def test_an_undo_whose_content_length_is_over_the_limit_is_refused_unread(
    case,
):
    """As POST does, a Content-Length over the limit is refused before the body
    is read. The body's source fails the row if it is read at all."""
    case.stage(entry("F-1", staged_by="steve"))

    async def receive():
        raise AssertionError("the body was read")

    scope = {
        "type": "http",
        "method": "DELETE",
        "path": "/api/delta/F-1",
        "query_string": b"",
        "headers": [
            (b"content-length", str(_MAX_DELTA_SIZE + 1).encode()),
            (b"content-type", b"application/json"),
            (b"x-examiner", b"steve"),
        ],
        "path_params": {"id": "F-1"},
    }
    r = await delete_delta_item(Request(scope, receive))
    assert r.status_code == 413, r.body
    assert json.loads(r.body)["error"] == "Request body too large (max 1 MB)"
    assert _staged(case) == [["F-1", "approve", "steve"]]


@pytest.mark.parametrize(
    "size, status, staged",
    [
        (_MAX_DELTA_SIZE, 200, []),
        (_MAX_DELTA_SIZE + 1, 413, [["F-1", "approve", "steve"]]),
    ],
    ids=["at-the-limit", "over-the-limit"],
)
async def test_an_undo_body_sent_chunked_is_held_to_the_limit_once_read(
    case, size, status, staged
):
    """No Content-Length (a chunked body), so only the length of the body read
    can refuse it. The body is the well-formed one of the row above, padded
    with spaces to `size` bytes and sent in 64 KiB chunks."""
    case.stage(entry("F-1", staged_by="steve"))
    body = json.dumps({"entries": [entry("F-1")]}).encode()
    body = body[:-1] + b" " * (size - len(body)) + body[-1:]
    assert len(body) == size
    step = 64 * 1024
    chunks = [body[i : i + step] for i in range(0, size, step)]
    sent = []

    async def receive():
        sent.append(chunks[len(sent)])
        more = len(sent) < len(chunks)
        return {"type": "http.request", "body": sent[-1], "more_body": more}

    scope = {
        "type": "http",
        "method": "DELETE",
        "path": "/api/delta/F-1",
        "query_string": b"",
        "headers": [
            (b"transfer-encoding", b"chunked"),
            (b"content-type", b"application/json"),
        ],
        "path_params": {"id": "F-1"},
        "state": {"examiner": "steve"},  # what the auth middleware sets
    }
    r = await delete_delta_item(Request(scope, receive))
    assert r.status_code == status, r.body
    assert len(sent) == len(chunks) > 1  # the whole body, in more than one part
    if status == 413:
        assert json.loads(r.body)["error"] == "Request body too large (max 1 MB)"
    assert _staged(case) == staged


# -- The page sends the versions it undoes


def _deletes(out) -> list:
    return [r for r in out["sent"] if r["method"] == "DELETE"]


def _actions(r) -> list:
    return sorted(e["action"] for e in r["body"]["entries"])


def test_an_undo_after_an_unsaved_change_removes_the_saved_decision(case):
    """Approved and saved, then rejected and undone before the reject saved:
    the server holds the approve, and the undo's DELETE names both."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // the approve is saved
T.setDeltaEntry(F('F-1', 'reject'));                 // not saved yet
T.selectedId = 'F-1'; T.doSkip(); await settle();
await answerAll(); await fire(); await answerAll();
""",
    )
    [d] = _deletes(out)
    assert _actions(d) == ["approve", "reject"] and d["answer"] == 200
    assert out["own"] == [] and disk == []


def test_an_undo_after_an_in_place_edit_removes_the_saved_decision(case):
    """The page's edit paths change an entry's fields in place and set it
    again: the version saved before the edit is still named."""
    out, disk = _check(
        case,
        """
const e = F('F-1', 'reject'); e.rejection_reason = 'first';
T.setDeltaEntry(e);
await fire(); await answerAll();                     // saved
e.rejection_reason = 'second'; T.setDeltaEntry(e);   // edited in place, not saved
T.selectedId = 'F-1'; T.doSkip(); await settle();
await answerAll(); await fire(); await answerAll();
""",
    )
    [d] = _deletes(out)
    reasons = sorted(v.get("rejection_reason") for v in d["body"]["entries"])
    assert reasons == ["first", "second"] and d["answer"] == 200
    assert out["own"] == [] and disk == []


def test_a_decision_loaded_from_the_server_is_named_by_its_undo(case):
    """Staged in an earlier visit: a refresh's copy is a version too. This is
    the page's second load; the row below covers the first."""
    case.stage(entry("F-1", "reject", staged_by="steve"))
    out, disk = _check(
        case,
        """
SERVER.items = [{ id: 'F-1', type: 'finding', action: 'reject', modifications: {},
                  staged_by: 'steve' }];
T.loadAll(); await settle(); await answerAll();
T.selectedId = 'F-1'; T.doSkip(); await settle();
await answerAll(); await fire(); await answerAll();
""",
    )
    [d] = _deletes(out)
    assert _actions(d) == ["reject"] and d["answer"] == 200
    assert disk == []


def test_a_saved_decision_changed_and_undone_on_a_page_just_opened_is_removed(case):
    """The page opens as it does in a browser: the load that reads the case is
    the one that brings the examiner's saved approve. Rejected, then undone
    before the reject saved: the undo's DELETE names the saved approve too, the
    real route answers 200 (not 404), and after every request (POSTs through
    the merge) nothing of the examiner's is staged."""
    case.stage(entry("F-1", staged_by="steve"))
    out = _run(
        """
SERVER.items = [{ id: 'F-1', type: 'finding', action: 'approve', modifications: {},
                  staged_by: 'steve' }];
T.loadAll(); await settle(); await answerAll();      // the page opens
T.setDeltaEntry(F('F-1', 'reject'));                 // not saved yet
T.selectedId = 'F-1'; T.doSkip(); await settle();
await answerAll(); await fire(); await answerAll();
""",
        start="",
    )
    [d] = _deletes(out)
    assert _actions(d) == ["approve", "reject"], d
    assert out["own"] == [] and _apply(case, out["sent"]) == []
    assert "Review undone" in out["toasts"]


def test_closing_the_page_sends_each_undo_not_done_once_more_with_keepalive(case):
    """The one out (sent with the page open, without keepalive) is sent again;
    the one waiting behind it is sent once."""
    out = _run(
        """
T.setDeltaEntry(F('F-1')); T.setDeltaEntry(F('F-2'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // F-1's DELETE is out
T.selectedId = 'F-2'; T.doSkip(); await settle();    // F-2's waits for it
unload();
"""
    )
    f1 = [r for r in _deletes(out) if r["url"] == "/api/delta/F-1"]
    f2 = [r for r in _deletes(out) if r["url"] == "/api/delta/F-2"]
    assert [r["keepalive"] for r in f1] == [False, True], f1
    assert [(r["keepalive"], _actions(r)) for r in f2] == [(True, ["approve"])], f2


def test_an_undo_out_when_the_page_closes_still_reaches_the_server(case):
    """The browser cancels a request sent without keepalive when the page
    closes. The undo out has none (the page is open when it goes), so the
    page's close sends it again with keepalive."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is out
unload();
for (const p of pending.splice(0)) {                 // the browser closes the page
  if (p[4] >= 0 && !sent[p[4]].keepalive) sent[p[4]].answer = 'cancelled';
}
""",
    )
    out_one, again = _deletes(out)
    assert out_one["answer"] == "cancelled", out_one
    assert again["keepalive"] and _actions(again) == ["approve"], again
    assert disk == []


def test_a_close_copy_of_an_undo_that_already_reached_the_server_is_done(case):
    """The undo out reached the server (200) as the page closed, so the close's
    keepalive copy finds nothing: the real route's 404. No error, nothing put
    back, nothing staged."""
    out, disk = _check(
        case,
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is out
unload();                                            // sent again, with keepalive
await answerAll();                                   // the first reached the server
for (const r of sent) if (r.keepalive && r.method === 'DELETE') r.answer = 404;
""",
    )
    first, again = _deletes(out)
    assert first["answer"] == 200 and again["keepalive"] and again["answer"] == 404
    assert "error" not in out["statuses"] and out["own"] == [] and disk == []


def test_an_open_page_undoes_a_decision_over_the_keepalive_quota(case):
    """A reject reason of 70,000 characters puts the undo's DELETE over the
    browser's 64 KiB keepalive quota. With the page open it goes without
    keepalive: the real route answers 200 and nothing is staged."""
    out, disk = _check(
        case,
        """
const e = F('F-1', 'reject'); e.rejection_reason = 'x'.repeat(70000);
T.setDeltaEntry(e);
await fire(); await answerAll();                     // staged and saved
T.selectedId = 'F-1'; T.doSkip(); await settle();
await answerAll(); await fire(); await answerAll();
""",
    )
    [d] = _deletes(out)
    assert (d["keepalive"], d["answer"]) == (False, 200), d["answer"]
    assert out["own"] == [] and disk == []


REFUSED = "Unknown fields in delta item: reviewer_note"


def test_an_undo_the_server_refuses_400_puts_the_review_back_and_says_why(case):
    """A 400 is not a finished undo, as a 404 is. The decision was saved, then
    edited in place with a field the server refuses, and undone before that
    saved: the DELETE names that version, and the server refuses the whole
    body, so the saved decision stays, on the page too."""
    out, disk = _check(
        case,
        f"""
const e = F('F-1');
T.setDeltaEntry(e);
await fire(); await answerAll();                     // the approve is saved
e.reviewer_note = 'x'; T.setDeltaEntry(e);           // edited in place, not saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is out
await fail(take('DELETE'), 400, {json.dumps(REFUSED)});
""",
    )
    [d] = _deletes(out)
    assert d["answer"] == 400
    assert disk == [["F-1", "approve"]] and out["own"] == [["F-1", "approve"]]
    assert out["statuses"][-1] == "error" and out["said"][-1] == REFUSED
    assert "Review undone" not in out["toasts"]
    again = case.client.request(
        "DELETE", d["url"], json=d["body"], headers={"x-examiner": "steve"}
    )
    assert again.json()["error"] == REFUSED  # the text fail() gave is the server's


def test_an_own_decision_the_page_never_saw_survives_the_undo_and_its_404_is_done(
    case,
):
    """GUARD, an undo after another tab's reject; both halves are pinned. The approve
    is saved; the same examiner's other tab then saves a reject for F-1, which
    this page never loads. The undo's DELETE names only the approve, so the
    server answers 404 and keeps the reject (the server half), and the page
    takes the 404 as a finished undo (the page half)."""
    out = _run(
        """
T.setDeltaEntry(F('F-1'));
await fire(); await answerAll();                     // the approve is saved
T.selectedId = 'F-1'; T.doSkip(); await settle();    // its DELETE is out
await fail(take('DELETE'), 404);
await fire(); await answerAll();
"""
    )
    sent = out["sent"]
    assert sent[0]["method"] == "POST", sent
    _apply(case, sent, order=[0])
    tab = sent[0]["body"]  # the other tab: the same examiner and case, a reject
    tab = {**tab, "items": [{**tab["items"][0], "action": "reject"}]}
    assert case.post(sent[0]["url"], tab).status_code == 200
    disk = _apply(case, sent, order=range(1, len(sent)))
    [d] = _deletes(out)
    assert _actions(d) == ["approve"] and d["answer"] == 404
    assert disk == [["F-1", "reject"]]  # the server half: the unseen one stays
    assert _posts(out)[-1]["items"] == []
    assert out["own"] == [] and "Review undone" in out["toasts"]  # the page half
    assert "error" not in out["statuses"]
