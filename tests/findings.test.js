const assert = require("node:assert/strict");
const test = require("node:test");
const { reviewId, reviewOf, setReview, setWholeReview, newSince, commonValues, exclusionProblem, visibleFindings, fileCoverage, guessKind, startLine, traceAddress } = require("../static/findings.js");
const { mergeVersions } = require("../static/merge.js");

const subject = (value, count = 1) => ({ kind: "user", value, count });
const finding = (id, level, ...subjects) => ({ id, title: id, level, subjects, events: subjects.reduce((sum, { count }) => sum + count, 0) });
const file = (more = {}) => ({ known: true, confirmed: true, events: 5, timed: 5, zone_unknown: 0, people: 5, addresses: 5, ...more });

test("a decision applies to one account in one finding, and can be undone", () => {
  const rule = finding("inbox-rule", "high", subject("a@example.com"), subject("b@example.com"));
  const reviews = setReview([], rule, rule.subjects[0], "dismissed", 1);
  assert.equal(reviewOf(reviews, rule, rule.subjects[0]).state, "dismissed");
  assert.equal(reviewOf(reviews, rule, rule.subjects[1]).state, "open");
  assert.deepEqual(setReview(reviews, rule, rule.subjects[0], "open", 2), []);
});

test("a dismissed finding returns when more events arrive, and a kept one stays kept", () => {
  const rule = finding("downloads", "medium");
  const dismissed = setReview([], rule, subject("a@example.com", 3), "dismissed", 1);
  assert.deepEqual(reviewOf(dismissed, rule, subject("a@example.com", 5)), { state: "open", more: 2 });
  assert.equal(reviewOf(dismissed, rule, subject("a@example.com", 2)).state, "dismissed");
  const kept = setReview([], rule, subject("a@example.com", 3), "kept", 1);
  assert.equal(reviewOf(kept, rule, subject("a@example.com", 5)).state, "kept");
});

test("the worst findings come first", () => {
  const answer = { findings: [finding("b", "low", subject("a")), finding("c", "critical", subject("a"), subject("b")), finding("a", "high", subject("a"))] };
  assert.deepEqual(visibleFindings(answer, [], "open").map(({ finding }) => finding.id), ["c", "a", "b"]);
  const reviews = setReview([], answer.findings[1], subject("a"), "kept", 1);
  assert.deepEqual(visibleFindings(answer, reviews, "kept").map(({ subjects }) => subjects.length), [1]);
});

test("a whole finding can be dismissed, except what was kept", () => {
  const [a, b, c] = ["a", "b", "c"].map(name => subject(name));
  const rule = finding("r", "high", a, b, c), other = finding("r2", "high", a);
  const kept = setReview(setReview([], rule, a, "kept", 1), other, a, "dismissed", 1);
  const all = setWholeReview(kept, rule, "dismissed", 2), states = (reviews, of = rule) => of.subjects.map(one => reviewOf(reviews, of, one).state);
  assert.deepEqual(states(all), ["kept", "dismissed", "dismissed"]);
  assert.deepEqual(states(all, other), ["dismissed"]);
  assert.deepEqual(states(setReview(all, rule, b, "open", 3)), ["kept", "open", "dismissed"]);
  assert.deepEqual(states(setWholeReview(all, rule, "open", 3)), ["kept", "open", "open"]);
  const grown = finding("r", "high", a, b, c, subject("d", 2));
  assert.equal(newSince(all, grown), 2);
  assert.deepEqual(states(all, grown), ["kept", "open", "open", "open"]);
});

test("what fills the list is suggested to exclude, and a wrong value is refused", () => {
  const findings = [{ subjects: [{ kind: "user", value: "a", ips: ["198.51.100.7", "203.0.113.9"] }, { kind: "user", value: "b", ips: ["203.0.113.9"] }] }, { subjects: [{ kind: "ip", value: "203.0.113.9", ips: ["203.0.113.9"] }, { kind: "user", value: "a", ips: [] }] }];
  assert.deepEqual(commonValues(findings), ["203.0.113.9", "a", "198.51.100.7", "b"]);
  for (const right of ["203.0.113.9", " 203.0.113.0/24 ", "2001:db8::/32", "203.0.113.*"]) for (const kind of ["", "ip"]) assert.equal(exclusionProblem(kind, right), "", right);
  for (const wrong of ["office", "203.0.113", "203.0.113.999", "1.2.3.4/8/8"]) assert.notEqual(exclusionProblem("ip", wrong), "", wrong);
  for (const wrong of ["", "*", "203.0.113.0/33", "0.0.0.0/0"]) assert.notEqual(exclusionProblem("", wrong), "", wrong);
  for (const right of ["*@example.com", "PC-7", "Failed login", "a/b"]) assert.equal(exclusionProblem("", right), "", right);
});

test("decisions of two people are combined", () => {
  const rule = finding("r", "high"), of = name => setReview([], rule, subject(name), "kept", 1);
  const { value, conflicts } = mergeVersions({}, { findings: of("a") }, { findings: of("b") });
  assert.deepEqual(value.findings.map(({ id }) => id).sort(), [reviewId(rule, subject("a")), reviewId(rule, subject("b"))]);
  assert.deepEqual(conflicts, []);
});

test("files with less certain coverage say why", () => {
  assert.deepEqual(fileCoverage(file()), { level: "full", limits: [] });
  assert.equal(fileCoverage(file({ known: false, confirmed: false })).level, "general");
  assert.match(fileCoverage(file({ confirmed: false })).limits[0], /not confirmed/);
  assert.match(fileCoverage(file({ zone_unknown: 5 })).limits[0], /time zone/);
  assert.equal(fileCoverage(file({ addresses: 0 })).level, "partly");
});

test("the type of a typed value is recognized", () => {
  const examples = { "203.0.113.7": "ip", "2001:db8::1": "ip", "a@example.com": "user", "EXAMPLE\\alex": "user", "example.com": "domain", "https://example.com/a": "url", "<1@example.com>": "message", ["a".repeat(64)]: "hash", alex: "user" };
  for (const [text, kind] of Object.entries(examples)) assert.equal(guessKind(text), kind, text);
});

test("the line for the write-up says likely, and names the log", () => {
  const event = { ts: 0, event: "Clicked", actor: "a@example.com", ip: "", file: "clicks.csv" };
  assert.equal(startLine({ start: { event } }, () => "09:00"), "Likely start: 09:00, Clicked (a@example.com), seen in clicks.csv. This is the earliest sign in the imported logs.");
  assert.equal(startLine({ start: null }, () => ""), "");
});

test("a value with special characters survives the address", () => {
  const address = traceAddress("c1", "url", "https://example.com/?a=1&b=2#x");
  assert.equal(new URLSearchParams(address.split("?")[1]).get("value"), "https://example.com/?a=1&b=2#x");
});
