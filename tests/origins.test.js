// Run with: node --test tests/origins.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { timelineOrigins, iocOrigin, lineOrigin, markLines, followEdit, rememberLines, bringBack, lineSources, withGuesses, writtenBy, addedBy, paintPieces, originHref } = require("../static/origins.js");
const { mergeTimeline, mergeIoc } = require("../static/duplicates.js");
const { mergeVersions, mergeLookups } = require("../static/merge.js");
const { applyPlan } = require("../static/ai-import.js");

const trace = { from: "trace", name: "203.0.113.9", kind: "ip", value: "203.0.113.9", at: 5 };
const finding = { from: "finding", name: "Suspicious sign-in", target: "rule-1|user:alex@example.org", at: 6 };

test("a timeline entry names where it was added and its log event", () => {
  assert.deepEqual(timelineOrigins({ ev: 7, repo: "r1", source: "login / a", origin: finding }), [finding, { from: "logs", name: "login / a", ev: 7, repo: "r1" }]);
  assert.deepEqual(timelineOrigins({ source: "manual", ev: null }), []);
});

test("entries from before origins were kept still say what can be known", () => {
  const notes = [{ id: "n1", text: "Called the user" }];
  assert.deepEqual(timelineOrigins({ ev: null, source: "analyst note", detail: "Called the user" }, notes), [{ from: "note", target: "n1" }]);
  assert.deepEqual(timelineOrigins({ ev: null, source: "analyst note", detail: "Removed since" }, notes), [{ from: "note", target: "" }]);
  assert.deepEqual(timelineOrigins({ ev: null, source: "AI import" }), [{ from: "ai" }]);
  assert.deepEqual(iocOrigin({ source_entities: ["e1"] }, [{ id: "e1", field: "Sender", event_ids: [4, 9] }]), { from: "logs", name: "Sender", ev: 4 });
  assert.equal(iocOrigin({ source_entities: [] }, []), null);
});

test("a mark opens the place it names", () => {
  assert.equal(originHref(finding, "c1"), "#/case/c1/findings?finding=rule-1%7Cuser%3Aalex%40example.org");
  assert.equal(originHref(trace, "c1"), "#/case/c1/findings?kind=ip&value=203.0.113.9");
  assert.equal(originHref({ from: "logs", ev: 0, repo: "r1" }, "c1"), "#/case/c1/logs?repo=r1&event=0");
  assert.equal(originHref({ from: "graph", kind: "ip", value: "203.0.113.9" }, "c1"), "#/case/c1/graph?focus=ip%3A203.0.113.9");
  assert.equal(originHref({ from: "graph", target: "matrix" }, "c1"), "#/case/c1/graph?view=matrix");
  for (const origin of [{ from: "logs", name: "deleted.csv" }, { from: "ai" }, { from: "note", target: "n1" }]) assert.equal(originHref(origin, "c1"), "");
});

const me = { from: "person", at: 9 }, ai = { from: "ai", at: 1 };
/* Edits the lines of a field one after another, and says what is from where. */
function editor(lines, list) {
  const edit = (after) => { list = followEdit(list, "f", lines, after, me); lines = after; return shown(); };
  const shown = () => lines.map((line) => paintPieces(line, [line], (text) => list.find((item) => item.text === text.trim())).map(({ text, origin }) => [text, origin?.from]));
  edit.list = () => list;
  return edit;
}
const from = (...lines) => editor(lines, markLines([], "f", lines, ai, lines));

test("only what someone adds to a line is theirs", () => {
  const edit = from("The user opened the link", "Second");
  assert.deepEqual(edit(["The user opened the link.", "Second"]), [[["The user opened the link", "ai"], [".", "person"]], [["Second", "ai"]]]);
  assert.deepEqual(edit(["The user soon opened the link.", "Second"])[0], [["The user ", "ai"], ["soon ", "person"], ["opened the link", "ai"], [".", "person"]]);
  assert.deepEqual(lineSources(edit.list(), "f", ["The user soon opened the link.", "Second"]), [ai, me]);
  edit(["The user opened the link.", "Second"]);
  assert.deepEqual(edit(["The user opened the link", "Second"])[0], [["The user opened the link", "ai"]]);
  assert.equal(edit.list().length, 2);
});

test("a changed word is theirs, and the rest of the line is not", () => {
  assert.deepEqual(from("The user opened the link")(["The user closed the link"])[0], [["The user ", "ai"], ["clos", "person"], ["ed the link", "ai"]]);
});

test("a changed letter is theirs alone, also in a short line", () => {
  assert.deepEqual(from("Someone opened it in edge today")(["Someone opened it in Edge today"])[0], [["Someone opened it in ", "ai"], ["E", "person"], ["dge today", "ai"]]);
  assert.deepEqual(from("bob")(["Bob"])[0], [["B", "person"], ["ob", "ai"]]);
  const edit = from("bob and amy");
  edit(["Bob and amy"]);
  assert.deepEqual(edit(["Bob and Amy"])[0], [["B", "person"], ["ob and ", "ai"], ["A", "person"], ["my", "ai"]]);
});

test("lines keep their origin when they are split, joined, moved or pushed down", () => {
  assert.deepEqual(from("One two")(["One", " two"]), [[["One", "ai"]], [[" two", "ai"]]]);
  assert.deepEqual(from("One", "two")(["Onetwo"]), [[["Onetwo", "ai"]]]);
  assert.deepEqual(from("One", "Two")(["New", "One", "Two"]), [[["New", "person"]], [["One", "ai"]], [["Two", "ai"]]]);
  const edit = from("One", "Two");
  edit(["Two"]);
  assert.deepEqual(edit(["Two", "One"]), [[["Two", "ai"]], [["One", "ai"]]]);
});

test("undoing a change brings back the earlier marks", () => {
  const earlier = new Map();
  let lines = ["Opened it in edge", "Second", "Older"], list = markLines([], "f", ["Opened it in edge", "Second"], ai, lines);
  const first = list, edit = (after) => {
    rememberLines(earlier, list, "f", lines);
    list = bringBack(earlier, followEdit(list, "f", lines, after, me), list);
    lines = after;
  };
  const start = lines;
  for (const changed of [["Opened it in Edge", "Second", "Older"], ["Opened it in edgeSecond", "Older"], ["Opened it in edge", "Second", "Older."]]) {
    edit(changed);
    const marks = list;
    edit(start);
    assert.deepEqual(new Set(list), new Set(first));
    edit(changed);
    for (const line of changed) assert.deepEqual(list.find(({ text }) => text === line), marks.find(({ text }) => text === line));
    edit(start);
  }
});

test("a line that was replaced is the analyst's own", () => {
  for (const text of ["N", "L", "Nobody else was affected", "Lateral movement was not found"]) {
    const edit = from("Likely start: 09:00");
    assert.deepEqual(edit([text]), [[[text, "person"]]]);
  }
});

test("adding to a line of an unknown source leaves the rest unknown", () => {
  assert.deepEqual(editor(["Older"], [])(["Older."]), [[["Older", "unknown"], [".", "person"]]]);
});

test("lines that are gone are forgotten when others are marked", () => {
  const list = markLines(markLines([], "analysis", ["Old"], trace, ["Old"]), "analysis", ["New"], finding, ["New"]);
  assert.deepEqual(list, [{ field: "analysis", text: "New", origin: finding }]);
});

test("each place has one mark, and a text of several lines is marked line by line", () => {
  const lines = ["a", "b", "own", "c"], list = markLines(markLines([], "findings", ["a\nb"], ai, ["a\nb", "own"]), "findings", ["c"], { from: "ai", at: 2 }, lines);
  assert.deepEqual(lineSources(list, "findings", lines), [ai]);
  assert.equal(lineOrigin(list, "findings", "b"), ai);
});

test("AI import marks what it adds", () => {
  const kase = { response_mode: "assisted", fields: { comp_user: "a@example.org, b@example.org" } };
  applyPlan(kase, [{ change: { field: "severity", value: "High" } }, { change: { line: "comp_user", text: "c@example.org" } }, { change: { bullet: "analysis", text: "Read the logs." } }, { change: { ioc: { kind: "ip", value: "203.0.113.9" } } }], { newId: () => "id", now: 5 });
  assert.deepEqual(kase.line_origins.map(({ field, text }) => [field, text]), [["severity", "High"], ["comp_user", "c@example.org"], ["analysis", "Read the logs."]]);
  assert.deepEqual(kase.iocs[0].origin, { from: "ai", at: 5 });
});

test("merging two entries keeps an origin", () => {
  assert.equal(mergeTimeline({ id: "a", ts: 1, title: "Sign-in", ev: 3 }, { id: "b", ts: 1, title: "Sign-in", ev: 3, origin: finding }).origin, finding);
  assert.equal(mergeIoc({ kind: "ip", value: "203.0.113.9" }, { kind: "ip", value: "203.0.113[.]9", origin: trace }, mergeLookups).origin, trace);
  assert.equal("origin" in mergeIoc({ kind: "ip", value: "203.0.113.9" }, { kind: "ip", value: "203.0.113[.]9" }, mergeLookups), false);
});

test("two people who add the same thing from different places are not asked about it", () => {
  const ioc = origin => ({ iocs: [{ kind: "ip", value: "203.0.113.9", note: "", source_entities: [], origin }] });
  const { value, conflicts } = mergeVersions({ iocs: [] }, ioc(trace), ioc(finding));
  assert.equal(conflicts.length, 0);
  assert.deepEqual(value.iocs.map(({ origin }) => origin), [finding]);
});

test("lines without an origin get the one their text gives away", () => {
  const list = [{ field: "analysis", text: "Known", origin: { from: "finding" } }];
  const guess = (text) => (text === "Typed" ? null : { from: "playbook" });
  const all = withGuesses(list, "analysis", ["Known", " Suggested ", "Typed", ""], guess);
  assert.equal(lineOrigin(all, "analysis", "Known").from, "finding");
  assert.equal(lineOrigin(all, "analysis", "Suggested").from, "playbook");
  assert.equal(all.length, 2);
});

test("the audit trail says which older lines and entries someone typed", () => {
  const entries = [
    { area: "writeup", field: "analysis", before: "One", after: "One\nTwo", by: "sam", computer: "PC-2", at: 3 },
    { area: "timeline", action: "added", id: "t1", by: "kim", at: 2 },
    { area: "case", action: "created", by: "alex", at: 1 },
  ];
  assert.deepEqual(writtenBy(entries, "analysis", "Two"), { from: "person", at: 3 });
  assert.equal(writtenBy(entries, "analysis", "One"), null);
  assert.equal(writtenBy(entries, "owner", "Alex").from, "created");
  assert.equal(addedBy(entries, "timeline", "t1").at, 2);
  assert.equal(addedBy(entries, "timeline", "t2"), null);
});

test("names from a test build don't split what investigators typed", () => {
  const typed = (text, name) => ({ field: "analysis", text, origin: { from: "person", name } });
  assert.equal(lineSources([typed("One", "sam on PC-2"), typed("Two")], "analysis", ["One", "Two"]).length, 1);
});

test("the pieces behind a box are its whole text", () => {
  const item = { text: "b.", origin: ai, parts: [{ start: 1, end: 2, origin: me }] }, itemFor = (line) => (line.trim() === "b." ? item : null);
  for (const [text, lines] of [["a\n\n b. ", ["a", "", " b. "]], ["a, b.; c", ["a", " b.", " c"]]]) {
    const pieces = paintPieces(text, lines, itemFor);
    assert.equal(pieces.map(({ text }) => text).join(""), text);
    assert.deepEqual(pieces.filter(({ origin }) => origin).slice(0, 2).map(({ text, origin, part }) => [text, origin.from, part]), [[" b", "ai", false], [".", "person", true]]);
  }
});

test("a line that gets its old text back gets its old mark back", () => {
  const ai = { from: "ai", at: 1 }, me = { from: "person", at: 2 }, memory = new Map();
  let list = [{ field: "f", text: "Over the edge", origin: ai }], lines = ["Over the edge", "Nobody knows"];
  const edit = (after) => {
    rememberLines(memory, list, "f", lines);
    list = bringBack(memory, followEdit(list, "f", lines, after, me), list);
    lines = after;
  };
  edit(["Over the Edge", "Nobody knows"]);
  assert.deepEqual(list[0].parts, [{ start: 9, end: 10, origin: me }]);
  edit(["Over the edge", "Nobody knows"]);
  assert.deepEqual(list, [{ field: "f", text: "Over the edge", origin: ai }]);
  edit(["Over the edge", "Nobody knows."]);
  assert.equal(list.length, 2);
  edit(["Over the edge", "Nobody knows"]);
  assert.deepEqual(list, [{ field: "f", text: "Over the edge", origin: ai }]);
});
