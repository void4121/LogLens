// Run with: node --test tests/audit.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { AREAS, headline, lineChanges, stillThere, effect, logSetNow, shownEntries, person } = require("../static/audit.js");

test("a change is told in plain words", () => {
  const labels = { status: "Status", "report:timeline": "Timeline of events" };
  const told = [
    [{ action: "created", area: "case" }, "Created the case"],
    [{ action: "changed", area: "details", id: "status", field: "status", before: "Open", after: "Closed" }, "Changed Status"],
    [{ action: "changed", area: "tasks", id: "Call", field: "done", after: "true" }, "Completed a task"],
    [{ action: "changed", area: "tasks", id: "Call", field: "done", before: "true" }, "Reopened a task"],
    [{ action: "changed", area: "tasks", field: "done", count: 30 }, "Changed whether 30 tasks are done"],
    [{ action: "changed", area: "timeline", id: "a", field: "ts" }, "Changed the time of a timeline entry"],
    [{ action: "added", area: "iocs", count: 30 }, "Added 30 indicators"],
    [{ action: "added", area: "links", id: "c1", field: "unlinked", after: "true" }, "Unlinked a case"],
    [{ action: "changed", area: "links", id: "c1", field: "unlinked", before: "true" }, "Linked a case again"],
    [{ action: "undone", was: "changed", area: "links", id: "c1", field: "unlinked", before: "true" }, "Undid: Unlinked a case"],
    [{ action: "added", area: "logs", id: "default", name: "a.csv", count: 30 }, "Imported a log file"],
    [{ action: "removed", area: "logs", id: "default", count: 30 }, "Cleared the logs"],
    [{ action: "added", area: "findings", id: "r|*", after: "dismissed" }, "Dismissed a finding"],
    [{ action: "removed", area: "findings", id: "r|*", before: "dismissed" }, "Put a finding back to review"],
    [{ action: "changed", area: "report", id: "timeline", field: "review", after: "approved" }, "Marked as reviewed: Timeline of events"],
  ];
  for (const [entry, words] of told) assert.equal(headline(entry, labels), words);
});

test("an undo is told as what it undid", () => {
  const undone = { action: "undone", was: "added", area: "findings", id: "r|*", before: "dismissed" };
  assert.equal(headline(undone), "Undid: Dismissed a finding");
  assert.equal(headline({ ...undone, action: "redone", before: "", after: "dismissed" }), "Redid: Dismissed a finding");
  assert.equal(effect(undone), "removed");
  assert.equal(effect({ action: "added", undo: { undone: true } }), "removed");
  assert.equal(effect({ action: "added", undo: { undone: false } }), "added");
});

test("every part that is recorded has a name and a tab", () => {
  const rust = fs.readFileSync(path.join(__dirname, "../src/audit.rs"), "utf8").split("#[cfg(test)]")[0];
  const recorded = [...rust.matchAll(/area: "(\w+)"|Change::new\((?:"\w+"|action), "(\w+)"/g)].map(found => found[1] || found[2]);
  assert.ok(recorded.length > 12);
  for (const area of recorded) assert.ok(AREAS[area], area);
});

test("only the lines that differ are shown", () => {
  assert.deepEqual(lineChanges("One\nTwo\nTwo", "One\nTwo\nThree"), { removed: ["Two"], added: ["Three"] });
  assert.deepEqual(lineChanges("", "One"), { removed: [], added: ["One"] });
});

test("there is only a way to what is still in the case", () => {
  const data = { timeline: [{ id: "a" }], iocs: [{ kind: "ip", value: "203.0.113.9 " }, { id: "ioc:ip|192.0.2.1", kind: "ip", value: "192.0.2.10" }], checklist: [{ text: "Call" }] };
  const there = (area, id, more = {}) => stillThere({ action: "changed", area, id, ...more }, data, ["default", "r1"]);
  assert.ok(there("timeline", "a"));
  assert.ok(!there("timeline", "b"));
  assert.ok(!there("timeline", "b", { action: "removed" }));
  assert.ok(!there("timeline", "", { action: "removed", count: 30 }));
  assert.ok(there("timeline", "", { action: "removed", count: 30, undo: { undone: true } }), "brought back");
  assert.ok(there("tasks", "Ring", { field: "text", before: "Call", after: "Ring", undo: { undone: true } }), "its old name is back");
  assert.ok(there("iocs", "ioc:ip|203.0.113.9"));
  assert.ok(there("iocs", "ioc:ip|192.0.2.1"), "corrected since");
  assert.ok(there("tasks", "Call"));
  assert.ok(there("logs", "r1"));
  assert.ok(!there("logs", "r2"));
  assert.ok(there("events", "r1:7"));
  assert.ok(there("findings", "r|*", { action: "removed" }), "back to review");
  assert.ok(!there("case", "", { action: "created" }));
});

test("logs are found in the set they were saved to", () => {
  const imported = { action: "added", area: "logs", id: "default", name: "a.csv", at: 1 }, tagged = { action: "changed", area: "events", id: "default:7", at: 2 };
  const saved = { action: "added", area: "log_sets", id: "r1", count: 5, at: 3 }, cleared = { action: "removed", area: "logs", id: "default", at: 4 };
  assert.equal(logSetNow(imported, [imported]), "default");
  assert.equal(logSetNow(imported, [cleared, saved, tagged, imported]), "r1");
  assert.equal(logSetNow(tagged, [cleared, saved, tagged, imported]), "r1");
  assert.equal(logSetNow(imported, [cleared, tagged, imported]), "");
});

test("changes can be filtered by tab, person and text", () => {
  const entries = [{ area: "tasks", by: "alex", computer: "PC1", name: "Call" }, { area: "iocs", by: "sam", computer: "PC2", name: "203.0.113.9" }];
  const find = filter => shownEntries(entries, filter, entry => entry.name).map(entry => entry.by);
  assert.deepEqual(find({}), ["alex", "sam"]);
  assert.deepEqual(find({ tab: "iocs" }), ["sam"]);
  assert.deepEqual(find({ who: person(entries[0]) }), ["alex"]);
  assert.deepEqual(find({ query: "CALL" }), ["alex"]);
});
