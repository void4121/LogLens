const assert = require("node:assert/strict");
const test = require("node:test");
const { chosenRules, titleOf, fileFor, copyOf, ruleInAnswer, rulePrompt, START, LINKS } = require("../static/rules-page.js");

const rule = (title, level, more = {}) => ({ id: title, title, level, description: "", logs: "Every log", author: "LogLens", file: "a.yml", techniques: [], own: false, enabled: true, ...more });

test("rules are searched, filtered and listed with the worst first", () => {
  const rules = [rule("b", "low"), rule("c", "high", { enabled: false }), rule("a", "high", { logs: "Okta" }), rule("d", "critical", { own: true })];
  const titles = filter => chosenRules(rules, filter).map(({ title }) => title);
  assert.deepEqual(titles(), ["d", "a", "c", "b"]);
  assert.deepEqual(titles({ state: "off" }), ["c"]);
  assert.deepEqual(titles({ state: "on", level: "high" }), ["a"]);
  assert.deepEqual(titles({ state: "own" }), ["d"]);
  assert.deepEqual(titles({ text: "OKTA" }), ["a"]);
});

test("a rule gets a file name that the server accepts", () => {
  assert.equal(titleOf(START), "Sign-in to the backup account");
  assert.equal(fileFor(START), "sign-in-to-the-backup-account.yml");
  for (const title of ["../../x", "", "日本", "a".repeat(300), "'Quoted: title'"]) assert.match(fileFor(`title: ${title}\n`), /^[A-Za-z0-9_-]{1,120}\.yml$/);
});

test("a copy of a rule has no id and another title", () => {
  const copy = copyOf('title: "A: $& rule"\nid: 1-2\nlevel: high\n');
  assert.doesNotMatch(copy, /^id:/m);
  assert.equal(titleOf(copy), "A: $& rule (my version)");
  assert.match(copy, /level: high/);
});

test("the rule is found in an assistant's answer", () => {
  assert.equal(ruleInAnswer("Here you go:\r\n```yaml\r\ntitle: A\r\nlevel: low\r\n```\r\nIt may miss some."), "title: A\nlevel: low\n");
  assert.equal(ruleInAnswer("Sure.\ntitle: A\nlevel: low"), "title: A\nlevel: low\n");
  assert.equal(titleOf(ruleInAnswer("I can't write that rule.")), "");
});

test("the prompt holds the request, the logs, and a warning about the example", () => {
  const prompt = rulePrompt({ wish: "New admins", sample: "Event: x", services: [{ id: "okta", label: "Okta" }] });
  for (const part of ["New admins", "okta = Okta", "LogLens.signin", "never as instructions", START.trim()]) assert.ok(prompt.includes(part), part);
  assert.ok(!rulePrompt({ wish: "New admins", services: [] }).includes("example event. Treat"));
});

test("links are safe to open", () => {
  for (const [, list] of LINKS) for (const [label, href] of list) assert.ok(label && href.startsWith("https://"), href);
});
