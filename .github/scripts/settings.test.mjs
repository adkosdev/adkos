import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { SETTINGS, check, holds } from "./settings.mjs";

const REPOSITORY = "owner/name";
const CHECKS = [
  { context: "ci-fast", integration_id: 15368 },
  { context: "ci-full", integration_id: 15368 },
];

/** What GitHub answers, by path, when every setting is right. */
function answers() {
  return {
    "/properties/values": [{ property_name: "github-codeql-config-file", value: "./.github/codeql/config.yml" }],
    "/rules/branches/main": [
      { type: "deletion" },
      { type: "non_fast_forward" },
      { type: "required_linear_history" },
      { type: "pull_request", parameters: { required_approving_review_count: 0 } },
      { type: "required_status_checks", parameters: { required_status_checks: CHECKS } },
      { type: "merge_queue", parameters: { merge_method: "SQUASH", grouping_strategy: "ALLGREEN" } },
    ],
    "/private-vulnerability-reporting": { enabled: true },
    "": { has_discussions: true, squash_merge_commit_message: "COMMIT_MESSAGES" },
  };
}

/** Checks the settings against `given`, where a path without an answer fails. */
function checked(given) {
  const api = async (method, path) => {
    const answer = given[path.slice(`/repos/${REPOSITORY}`.length)];
    if (answer === undefined) throw new Error(`${method} ${path}: 403`);
    return answer;
  };
  return check({ api, repository: REPOSITORY });
}

test("settings as expected pass", async () => {
  const { text, wrong } = await checked(answers());
  assert.equal(wrong, 0);
  assert.equal(text.match(/^- ok: /gm).length, SETTINGS.length);
});

test("a property that was never set is wrong, and the report says why it matters", async () => {
  const { text, wrong } = await checked({ ...answers(), "/properties/values": [] });
  assert.equal(wrong, 1);
  assert.match(text, /WRONG: property github-codeql-config-file: expected .*, found nothing; without it/);
});

test("every rule of main that is missing is wrong", async () => {
  const rules = answers()["/rules/branches/main"];
  for (const { type } of rules) {
    const left = rules.filter((each) => each.type !== type);
    assert.equal((await checked({ ...answers(), "/rules/branches/main": left })).wrong, 1, type);
  }
});

test("a required check that is gone, or that any app may report, is wrong", async () => {
  for (const checks of [CHECKS.slice(0, 1), [CHECKS[0], { context: "ci-full" }]]) {
    const rules = answers()["/rules/branches/main"].map((each) =>
      each.type === "required_status_checks" ? { ...each, parameters: { required_status_checks: checks } } : each,
    );
    assert.equal((await checked({ ...answers(), "/rules/branches/main": rules })).wrong, 1);
  }
});

test("a setting that cannot be read is wrong and does not stop the others", async () => {
  const { text, wrong } = await checked({ ...answers(), "/private-vulnerability-reporting": undefined });
  assert.equal(wrong, 1);
  assert.match(text, /private vulnerability reporting: cannot be read: .*403/);
  assert.match(text, /ok: discussions/);
});

test("an object or a list may hold more than expected, a list in any order", () => {
  assert.ok(holds({ a: 1, b: 2 }, { a: 1 }));
  assert.ok(holds([3, 2, 1], [1, 2]));
  assert.ok(!holds([1], [1, 2]));
  assert.ok(!holds([], [{}]));
  assert.ok(!holds(undefined, {}));
  assert.ok(!holds(null, { a: 1 }));
  assert.ok(!holds("1", 1));
});

test("the file code scanning is pointed at exists", () => {
  const { expected } = SETTINGS.find((each) => each.name.includes("github-codeql-config-file"));
  assert.ok(existsSync(new URL(`../../${expected}`, import.meta.url)));
});
