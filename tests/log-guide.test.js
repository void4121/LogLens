// Run with: node --test tests/log-guide.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { GUIDE_TOOLS, GUIDE_WHO, guideTools, guideSections, stillSuggested, requestedBy, suggestedDates, suggestedTargets, guideLines } = require("../static/log-guide.js");

const names = sections => sections.map(section => section.tool.name);

test("every tool and log is complete, with ids that are never repeated", () => {
  assert.equal(new Set(GUIDE_TOOLS.map(tool => tool.id)).size, GUIDE_TOOLS.length);
  for (const tool of GUIDE_TOOLS) {
    assert.match(tool.docs, /^https:\/\//, tool.name);
    assert.ok(tool.keeps && tool.steps.length && tool.logs.length, tool.name);
    assert.equal(new Set(tool.logs.map(log => log.id)).size, tool.logs.length, tool.name);
    for (const log of tool.logs) assert.ok(log.title && log.why && log.where && log.filter && GUIDE_WHO[log.who] && log.days > 0 && log.for.length, `${tool.name}: ${log.title}`);
  }
});

test("tools are listed from A to Z, or with the chosen ones first", () => {
  const all = guideTools().first.map(tool => tool.name);
  assert.deepEqual(all, [...all].sort((a, b) => a.localeCompare(b, "en")));
  assert.equal(guideTools().more.length, 0);
  const { first, more } = guideTools([{ id: "custom-1", name: "My tool", logs: ["Audit"] }], ["splunk", "okta"]);
  assert.deepEqual(first.map(tool => tool.name), ["Splunk", "Okta", "My tool"]);
  assert.equal(more.length, GUIDE_TOOLS.length - 2);
});

test("only chosen tools are shown, and endpoint logs are not suggested for payment fraud", () => {
  const guide = { tools: ["crowdstrike", "microsoft-purview"] };
  const fraud = guideSections(guide, "bec");
  assert.deepEqual(names(fraud.needed), ["Microsoft Purview"]);
  assert.deepEqual(names(fraud.extra), ["CrowdStrike Falcon"]);
  assert.deepEqual(names(guideSections(guide, "malware").needed), ["CrowdStrike Falcon"]);
  assert.equal(guideSections({}, "bec").needed.length, 0);
});

test("unclear incidents and the user's own playbooks suggest every log", () => {
  for (const category of ["soc", "other", "my-playbook"]) assert.equal(guideSections({ tools: ["crowdstrike"] }, category).needed[0].others.length, 0);
});

test("requests stay visible when a tool is unticked, edited or removed", () => {
  const custom = [{ id: "custom-1", name: "My tool", logs: ["New name"] }];
  const requests = [{ id: "a", tool: "okta", log: "signins" }, { id: "b", tool: "custom-1", log: "Old name" }, { id: "c", tool: "gone", log: "x" }];
  const { needed, lost } = guideSections({ tools: [], custom, requests }, "account");
  assert.deepEqual(names(needed), ["Okta", "My tool"]);
  assert.equal(needed[0].suggested.find(log => log.id == "signins").requests[0].id, "a");
  assert.deepEqual(needed[1].loose.map(request => request.id), ["b"]);
  assert.deepEqual(lost.map(request => request.id), ["c"]);
});

test("a log is suggested until someone requests it", () => {
  const signins = { id: "signins", for: ["account"], requests: [] }, okta = { id: "okta" };
  assert.equal(stillSuggested(okta, signins, "account"), true);
  assert.equal(stillSuggested(okta, signins, "malware"), false);
  assert.equal(stillSuggested({ id: "custom-1", custom: true }, signins, "account"), false);
  assert.equal(stillSuggested(okta, { ...signins, requests: [{ id: "r1" }] }, "account"), false);
});

test("a request says who asked for it, from the audit trail when it is older", () => {
  const entries = [
    { area: "log_requests", action: "changed", id: "r1", by: "sam", computer: "PC-2", at: 9 },
    { area: "log_requests", action: "added", id: "r1", by: "alex", computer: "PC-1", at: 5 },
  ];
  assert.deepEqual(requestedBy({ id: "r1" }, entries), { who: "alex on PC-1", at: 5 });
  assert.deepEqual(requestedBy({ id: "r1", origin: { from: "person", name: "kim on PC-3", at: 7 } }, entries), { who: "kim on PC-3", at: 7 });
  assert.deepEqual(requestedBy({ id: "r2" }, entries), { who: "", at: null });
});

test("dates start before the report and never reach into the future", () => {
  assert.deepEqual(suggestedDates({ rep_date: "2026-11-05" }, 30, "2026-12-23"), { from: "2026-10-06", to: "2026-11-12" });
  assert.deepEqual(suggestedDates({ rep_date: "11/5/2026" }, 7, "2026-11-06"), { from: "2026-10-29", to: "2026-11-06" });
  assert.deepEqual(suggestedDates({ rep_date: "last Tuesday", date: "2026-11-05" }, 14, "2026-12-23").from, "2026-10-22");
  assert.deepEqual(suggestedDates({}, 30, "2026-12-23"), { from: "", to: "" });
});

test("people and computers come from the case, without repeats", () => {
  const iocs = [{ kind: "user", value: "A@example.org" }, { kind: "ip", value: "203.0.113.9" }];
  assert.equal(suggestedTargets("users", { comp_user: "a@example.org\nb@example.org" }, iocs), "a@example.org, b@example.org");
  assert.equal(suggestedTargets("hosts", { host: "PC-1; PC-2" }, iocs), "PC-1, PC-2");
  assert.equal(suggestedTargets("network", {}, iocs), "203.0.113.9");
  assert.equal(suggestedTargets("users", {}), "");
  assert.deepEqual(guideLines(" Sign-ins \n\nsign-ins\nAudit"), ["Sign-ins", "Audit"]);
});
