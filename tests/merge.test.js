// Run with: node --test tests/merge.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { mergeVersions, sameContent } = require("../static/merge.js");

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
