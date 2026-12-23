// Run with: node --test tests/merge.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { mergeVersions, sameContent, iocId } = require("../static/merge.js");

const base = () => ({
  title: "Case",
  updated: 1,
  fields: { status: "Open", notes: "start" },
  notes_log: [{ id: "n1", text: "first" }],
  checklist: [{ text: "A", done: false }, { text: "B", done: false }, { text: "C", done: false }],
  iocs: [],
  response_attributes: { recovery: ["reset password"] },
});
const edit = change => { const value = base(); change(value); return value; };

test("notes added by two people are both kept", () => {
  const mine = edit(c => c.notes_log.push({ id: "n2", text: "mine" }));
  const theirs = edit(c => { c.updated = 9; c.notes_log.push({ id: "n3", text: "theirs" }); });
  const { value, conflicts } = mergeVersions(base(), mine, theirs);
  assert.deepEqual(value.notes_log.map(n => n.id).sort(), ["n1", "n2", "n3"]);
  assert.equal(value.updated, 9);
  assert.equal(conflicts.length, 0);
});

test("edits to different fields and tasks combine", () => {
  const mine = edit(c => { c.fields.status = "Closed"; c.checklist[0].done = true; });
  const theirs = edit(c => { c.fields.owner = "Sam"; c.checklist[1].done = true; });
  const { value, conflicts } = mergeVersions(base(), mine, theirs);
  assert.deepEqual(value.fields, { status: "Closed", notes: "start", owner: "Sam" });
  assert.deepEqual(value.checklist.map(t => !!t.done), [true, true, false]);
  assert.equal(conflicts.length, 0);
});

test("the same text changed twice is a conflict that can be settled either way", () => {
  const mine = edit(c => (c.fields.notes = "mine"));
  const theirs = edit(c => (c.fields.notes = "theirs"));
  const { value, conflicts } = mergeVersions(base(), mine, theirs);
  assert.equal(conflicts.length, 1);
  assert.equal(conflicts[0].label, "fields › notes");
  conflicts[0].apply("theirs");
  assert.equal(value.fields.notes, "theirs");
});

test("conflicts inside a list item and in a top-level field can be settled", () => {
  const mine = edit(c => { c.title = "Mine"; c.notes_log[0].text = "mine"; });
  const theirs = edit(c => { c.title = "Theirs"; c.notes_log[0].text = "theirs"; });
  const { value, conflicts } = mergeVersions(base(), mine, theirs);
  assert.equal(conflicts.length, 2);
  conflicts.forEach(conflict => conflict.apply(conflict.theirs));
  assert.equal(value.title, "Theirs");
  assert.equal(value.notes_log[0].text, "theirs");
});

test("a removal is honoured, but never removes something the other person edited", () => {
  const removed = edit(c => (c.notes_log = []));
  assert.equal(mergeVersions(base(), removed, edit(c => (c.title = "T"))).value.notes_log.length, 0);
  const edited = edit(c => (c.notes_log[0].text = "changed"));
  assert.equal(mergeVersions(base(), removed, edited).value.notes_log[0].text, "changed");
  assert.equal(mergeVersions(base(), edited, removed).value.notes_log[0].text, "changed");
});

test("a new order survives while the other person adds an item", () => {
  const mine = edit(c => c.checklist.reverse());
  const theirs = edit(c => c.checklist.splice(1, 0, { text: "New", done: false }));
  assert.deepEqual(mergeVersions(base(), mine, theirs).value.checklist.map(t => t.text), ["C", "B", "A", "New"]);
  assert.deepEqual(mergeVersions(base(), theirs, mine).value.checklist.map(t => t.text), ["C", "B", "A", "New"]);
});

test("list text edited by both people keeps both versions", () => {
  const mine = edit(c => (c.response_attributes.recovery = ["mine"]));
  const theirs = edit(c => (c.response_attributes.recovery = ["theirs"]));
  assert.deepEqual(mergeVersions(base(), mine, theirs).value.response_attributes.recovery.sort(), ["mine", "theirs"]);
});

test("server defaults, key order and save times are not differences", () => {
  assert.ok(sameContent({ id: "1", text: "x" }, { text: "x", updated_at: 5, by: "", done: false, tags: [], id: "1" }));
  const deleted = { pages: [] };
  const touched = { pages: [{ id: "p1", title: "Page", updated_at: 9 }] };
  assert.equal(mergeVersions({ pages: [{ id: "p1", title: "Page", updated_at: 1 }] }, deleted, touched).value.pages.length, 0);
});

const ioc = (value, extra = {}) => ({ kind: "ip", value, note: "", source_entities: [], ...extra });
const withIocs = (...iocs) => edit(c => (c.iocs = iocs));
const fixed = (from, to, extra) => ioc(to, { id: iocId(ioc(from)), ...extra });

test("two corrections of one indicator are one conflict, not two indicators", () => {
  const { value, conflicts } = mergeVersions(withIocs(ioc("1.1.1.1")), withIocs(fixed("1.1.1.1", "1.1.1.2")), withIocs(fixed("1.1.1.1", "1.1.1.3")));
  assert.equal(value.iocs.length, 1);
  assert.equal(conflicts.length, 1);
  assert.match(conflicts[0].label, /^iocs › .* › value$/);
  conflicts[0].apply(conflicts[0].theirs);
  assert.equal(value.iocs[0].value, "1.1.1.3");
});

test("a correction combines with a coworker's note on the uncorrected indicator", () => {
  const { value, conflicts } = mergeVersions(withIocs(ioc("1.1.1.1")), withIocs(fixed("1.1.1.1", "1.1.1.2")), withIocs(ioc("1.1.1.1", { note: "seen twice" })));
  assert.equal(conflicts.length, 0);
  assert.deepEqual(value.iocs.map(i => [i.value, i.note]), [["1.1.1.2", "seen twice"]]);
});

test("replacing one indicator with another does not touch a coworker's edit", () => {
  const { value } = mergeVersions(withIocs(ioc("1.1.1.1")), withIocs(ioc("9.9.9.9")), withIocs(ioc("1.1.1.1", { note: "bad" })));
  assert.deepEqual(value.iocs.map(i => [i.value, i.note]).sort(), [["1.1.1.1", "bad"], ["9.9.9.9", ""]]);
});

test("an indicator corrected here and added by a coworker appears once", () => {
  const { value } = mergeVersions(withIocs(ioc("1.1.1.1")), withIocs(fixed("1.1.1.1", "1.1.1.2")), withIocs(ioc("1.1.1.1"), ioc("1.1.1.2", { note: "added" })));
  assert.deepEqual(value.iocs.map(i => [i.value, i.note]), [["1.1.1.2", "added"]]);
});

const looked = (provider, at, summary, indicator = "192.0.2.1") => ({ provider, kind: "ip", indicator, verdict: "No detections", summary, details: [], at });

test("lookups by two people combine, and the newest from each provider wins without a conflict", () => {
  const { value, conflicts } = mergeVersions(
    withIocs(ioc("192.0.2.1", { lookups: [looked("VirusTotal", 1, "old")] })),
    withIocs(ioc("192.0.2.1", { lookups: [looked("VirusTotal", 5, "mine"), looked("AbuseIPDB", 5, "mine")] })),
    withIocs(ioc("192.0.2.1", { note: "seen", lookups: [looked("VirusTotal", 9, "theirs")] })));
  assert.equal(conflicts.length, 0);
  assert.equal(value.iocs[0].note, "seen");
  assert.deepEqual(value.iocs[0].lookups.map(l => [l.provider, l.summary]).sort(), [["AbuseIPDB", "mine"], ["VirusTotal", "theirs"]]);
});

test("looking up an indicator does not bring back one a coworker removed", () => {
  const { value } = mergeVersions(withIocs(ioc("192.0.2.1")), withIocs(ioc("192.0.2.1", { lookups: [looked("VirusTotal", 5, "mine")] })), withIocs());
  assert.equal(value.iocs.length, 0);
});
