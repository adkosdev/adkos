import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MAX_CHANGED_LINES,
  changedLines,
  closingComment,
  isExternal,
  problems,
  run,
  whatAndWhy,
} from "./contribution-gate.mjs";

const DESCRIBED = [
  "## What and why",
  "",
  "<!-- What changes, and the problem it solves. -->",
  "The shell lost the last character of a line pasted at the prompt.",
  "",
  "## How it was checked",
].join("\n");

function pr(fields = {}) {
  return {
    number: 7,
    state: "open",
    draft: false,
    base: { ref: "main" },
    user: { type: "User", login: "someone" },
    author_association: "CONTRIBUTOR",
    body: DESCRIBED,
    changed_files: 1,
    ...fields,
  };
}

function file(filename, additions, deletions = 0) {
  return { filename, additions, deletions };
}

test("maintainers and bots are not gated", () => {
  assert.equal(isExternal(pr({ author_association: "MEMBER" })), false);
  assert.equal(isExternal(pr({ user: { type: "Bot" } })), false);
  assert.equal(isExternal(pr({ author_association: "FIRST_TIME_CONTRIBUTOR" })), true);
});

test("a member with private membership is not gated", () => {
  assert.equal(isExternal(pr(), "write"), false);
  assert.equal(isExternal(pr(), "read"), true);
});

test("the description is the section without its comments", () => {
  assert.equal(
    whatAndWhy(DESCRIBED),
    "The shell lost the last character of a line pasted at the prompt.",
  );
  assert.equal(whatAndWhy("## What and why\n\n<!-- What changes. -->\n\n## How"), "");
  assert.equal(whatAndWhy(null), "");
  assert.equal(whatAndWhy("Fixed it."), "");
});

test("the section is found with CRLF line endings and any case", () => {
  const expected = "The shell lost the last character of a line pasted at the prompt.";
  assert.equal(whatAndWhy(DESCRIBED.replaceAll("\n", "\r\n")), expected);
  assert.equal(whatAndWhy(DESCRIBED.replace("What and why", "What And Why")), expected);
  assert.equal(whatAndWhy(DESCRIBED.replace("What and why", "What and whyever")), "");
});

test("a small, described pull request passes", () => {
  assert.deepEqual(problems(pr(), [file("libs/shell/src/line.rs", 20, 3)]), []);
});

test("an empty template is refused", () => {
  const found = problems(pr({ body: "## What and why\n\n## How it was checked" }), []);
  assert.match(found.join(), /What and why/);
});

test("lock files and audits do not count towards the size", () => {
  const files = [
    file("Cargo.lock", 900),
    file("xtask/Cargo.lock", 900),
    file("supply-chain/audits.toml", 900),
    file("libs/net/src/tcp.rs", 10),
  ];
  assert.equal(changedLines(files), 10);
  assert.deepEqual(problems(pr(), files), []);
});

test("a pull request over the size is refused", () => {
  const files = [file("kernel/src/lib.rs", MAX_CHANGED_LINES, 1)];
  assert.match(problems(pr(), files).join(), /more than/);
  assert.match(problems(pr({ changed_files: 51 }), []).join(), /more than/);
});

test("changes to .github, even by a rename, are refused", () => {
  const moved = { ...file("docs/ci.yml", 0), previous_filename: ".github/workflows/ci-fast.yml" };
  assert.match(problems(pr(), [file(".github/workflows/ci-fast.yml", 1)]).join(), /\.github/);
  assert.match(problems(pr(), [moved]).join(), /\.github/);
});

test("the comment lists every problem", () => {
  const comment = closingComment(["First.", "Second."], "https://example.org/CONTRIBUTING.md");
  assert.match(comment, /\(https:\/\/example\.org\/CONTRIBUTING\.md\)/);
  assert.match(comment, /^- First\.$/m);
  assert.match(comment, /^- Second\.$/m);
});

function fakeGithub(fields, permission, files) {
  const calls = [];
  const record = (name, data) => async (args) => {
    calls.push([name, args]);
    return { data };
  };
  const github = {
    paginate: async () => files,
    rest: {
      pulls: { get: record("get", pr(fields)), listFiles: null, update: record("update") },
      repos: { getCollaboratorPermissionLevel: record("permission", { permission }) },
      issues: { createComment: record("comment") },
    },
  };
  return { github, calls };
}

const context = {
  repo: { owner: "owner", repo: "repo" },
  serverUrl: "https://github.com",
  payload: { pull_request: { number: 7 } },
};

function actions(calls) {
  return calls.map(([name]) => name).filter((name) => name === "comment" || name === "update");
}

test("run comments on and closes a pull request that misses the minimum", async () => {
  const { github, calls } = fakeGithub({ body: "" }, "read", []);
  await run({ github, context });
  assert.deepEqual(actions(calls), ["comment", "update"]);
  assert.deepEqual(calls.at(-1)[1], { owner: "owner", repo: "repo", pull_number: 7, state: "closed" });
});

test("run leaves closed, draft and maintainers' pull requests alone", async () => {
  for (const [fields, permission] of [
    [{ body: "", state: "closed" }, "read"],
    [{ body: "", draft: true }, "read"],
    [{ body: "" }, "admin"],
  ]) {
    const { github, calls } = fakeGithub(fields, permission, []);
    await run({ github, context });
    assert.deepEqual(actions(calls), []);
  }
});
