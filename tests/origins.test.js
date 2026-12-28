// Run with: node --test tests/origins.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { timelineOrigins, iocOrigin, lineOrigin, markLines, followLines, lineGroups, withGuesses, markTyped, writtenBy, addedBy, lineNumbers, paintRows, originHref } = require("../static/origins.js");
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

test("a line keeps its origin while it is edited, moved or joined by others", () => {
  let lines = ["Typed by hand", "Likely start: 09:00"], list = markLines([], "attack_vector", [lines[1]], trace, lines);
  const edit = after => { list = followLines(list, "attack_vector", lines, after); lines = after; };
  edit(["Typed by hand", "Likely start: 09:00 UTC, from a phishing link"]);
  assert.equal(lineOrigin(list, "attack_vector", lines[1]), trace);
  edit(["Typed by hand", "Another", "Likely start: 09:00 UTC, from a phishing link"]);
  edit(["Typed by hand", "Another line", "Likely start: 09:00 UTC, from a phishing link"]);
  assert.deepEqual(lineGroups(list, "attack_vector", lines), [{ origin: trace, lines: [3] }]);
  assert.equal(lineOrigin(list, "containment", lines[2]), null);
});

test("a line that was replaced is no longer marked", () => {
  const list = markLines([], "analysis", ["Likely start: 09:00"], trace, ["Likely start: 09:00"]);
  for (const text of ["", "N", "Nobody else was affected"]) assert.equal(lineOrigin(followLines(list, "analysis", ["Likely start: 09:00"], [text]), "analysis", text), null);
});

test("lines that are gone are forgotten when others are marked", () => {
  const list = markLines(markLines([], "analysis", ["Old"], trace, ["Old"]), "analysis", ["New"], finding, ["New"]);
  assert.deepEqual(list, [{ field: "analysis", text: "New", origin: finding }]);
});

test("lines from one place share a mark", () => {
  const ai = { from: "ai", at: 1 }, lines = ["a", "b", "own", "c"];
  const list = markLines(markLines([], "findings", ["a", "b"], ai, lines), "findings", ["c"], { from: "ai", at: 2 }, lines);
  assert.deepEqual(lineGroups(list, "findings", lines).map(({ lines }) => lineNumbers(lines)), ["Lines 1-2, 4"]);
  assert.equal(lineNumbers([2]), "Line 2");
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

test("what someone types is marked as theirs, and the rest keeps its origin", () => {
  const me = { from: "person", name: "alex on PC-1" }, list = [{ field: "analysis", text: "Known", origin: { from: "finding" } }];
  const all = markTyped(list, "analysis", ["Known", "Old"], ["Known", "Old", "New", ""], me);
  assert.equal(lineOrigin(all, "analysis", "Known").from, "finding");
  assert.equal(lineOrigin(all, "analysis", "Old"), null);
  assert.equal(lineOrigin(all, "analysis", "New"), me);
  assert.equal(all.length, 2);
  assert.equal(markTyped(all, "analysis", ["Known", "Old", "New"], ["Known", "Old"], me).length, 1);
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
  assert.equal(lineGroups([typed("One", "sam on PC-2"), typed("Two")], "analysis", ["One", "Two"]).length, 1);
});

test("the text behind a box is split into its lines, or into the items of one line", () => {
  const originOf = (line) => (line.trim() === "b" ? { from: "ai" } : null);
  assert.deepEqual(paintRows("a\n\nb", ["a", "", "b"], originOf).map(([{ text, from }]) => [text, from]), [["a", ""], ["", ""], ["b", "ai"]]);
  const [row] = paintRows("a, b; c", ["a", " b", " c"], originOf);
  assert.equal(row.map(({ text }) => text).join(""), "a, b; c");
  assert.deepEqual(row.filter(({ from }) => from), [{ text: " b", from: "ai" }]);
  assert.equal(lineNumbers([1, 2], "Item"), "Items 1-2");
});
