import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import {
  MAX_CHANGED_FILES,
  MAX_CHANGED_LINES,
  changedLines,
  closingComment,
  gateAll,
  isExternal,
  isMaintainerOnly,
  openPullRequests,
  problems,
  restClient,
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

test("the size counts every line added and deleted", () => {
  assert.equal(changedLines([file("libs/net/src/tcp.rs", 10, 2), file("docs/net.md", 3)]), 15);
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
  for (const path of [
    "xtask/src/main.rs",
    ".cargo/config.toml",
    "supply-chain/audits.toml",
    "Cargo.toml",
    "libs/shell/Cargo.toml",
    "Cargo.lock",
    "fuzz/Cargo.lock",
    "core/build.rs",
    "deny.toml",
    "rust-toolchain.toml",
    "fuzz/.cargo/config.toml",
    "libs/x/.cargo/config.toml",
    "fuzz/supply-chain/config.toml",
    "rust-toolchain",
    "fuzz/rust-toolchain.toml",
    "libs/x/clippy.toml",
    ".rustfmt.toml",
    "core/linker.ld",
    "docs/guarantees.md",
    "docs/guarantees/key-service.md",
    "docs/FOUNDATIONS.md",
    "docs/limits.md",
    ".config/nextest.toml",
    ".gitattributes",
    "libs/net/.gitattributes",
  ]) {
    assert.match(problems(pr(), [file(path, 1)]).join(), /how the code is checked/, path);
  }
  const ordinary = ["docs/build.rs.md", "libs/xtask-notes.rs", "libs/fs/src/build.rs", "docs/debt.md", "docs/debt/jump-tables.md"];
  assert.deepEqual(problems(pr(), ordinary.map((path) => file(path, 1))), []);
});

test("the comment lists every problem", () => {
  const comment = closingComment(["First.", "Second."], "https://example.org/CONTRIBUTING.md");
  assert.match(comment, /\(https:\/\/example\.org\/CONTRIBUTING\.md\)/);
  assert.match(comment, /^- First\.$/m);
  assert.match(comment, /^- Second\.$/m);
});

function commit(sha, email, message) {
  return { sha: sha.repeat(40), commit: { author: { email }, message } };
}

const SIGNED = commit("a", "ada@example.org", "Fix\n\nSigned-off-by: Ada <ada@example.org>");

test("every outside commit is signed off by its author", () => {
  const files = [file("libs/shell/src/line.rs", 20, 3)];
  assert.deepEqual(problems(pr(), files, [SIGNED]), []);
  const unsigned = commit("b", "ada@example.org", "Fix");
  const other = commit("c", "ada@example.org", "Fix\n\nSigned-off-by: Eve <eve@example.org>");
  const found = problems(pr(), files, [SIGNED, unsigned, other]);
  assert.equal(found.length, 2);
  assert.match(found[0], /^Commit bbbbbbbbbbbb /);
  assert.match(found[1], /^Commit cccccccccccc /);
  assert.match(problems(pr({ commits: 251 }), files, [SIGNED]).join(), /more than 250 commits/);
});

function fakeApi(fields, permission, files, commits = [SIGNED]) {
  const calls = [];
  const answers = {
    [`GET ${BASE}`]: pr(fields),
    [`GET /repos/owner/repo/collaborators/someone/permission`]: { permission },
    [`GET ${BASE}/files?per_page=100`]: files,
    [`GET ${BASE}/commits?per_page=100&page=1`]: commits,
  };
  const api = async (method, path, body) => {
    calls.push([method, path, body]);
    return answers[`${method} ${path}`] ?? {};
  };
  return { api, calls };
}

const BASE = "/repos/owner/repo/pulls/7";
const target = { repository: "owner/repo", number: 7, serverUrl: "https://github.com" };

function actions(calls) {
  return calls.filter(([method]) => method !== "GET").map(([method, path]) => `${method} ${path}`);
}

test("run comments on and closes a pull request that misses the minimum", async () => {
  const { api, calls } = fakeApi({ body: "" }, "read", []);
  await run({ api, ...target });
  assert.deepEqual(actions(calls), ["POST /repos/owner/repo/issues/7/comments", `PATCH ${BASE}`]);
  assert.deepEqual(calls.at(-1)[2], { state: "closed" });
});

test("run closes a described pull request with an unsigned commit", async () => {
  const { api, calls } = fakeApi({}, "read", [], [commit("d", "ada@example.org", "Fix")]);
  await run({ api, ...target });
  assert.deepEqual(actions(calls), ["POST /repos/owner/repo/issues/7/comments", `PATCH ${BASE}`]);
  assert.match(calls.at(-2)[2].body, /Signed-off-by/);
});

test("run leaves a described, small and signed pull request open", async () => {
  const { api, calls } = fakeApi({}, "read", [file("libs/shell/src/line.rs", 20, 3)]);
  await run({ api, ...target });
  assert.deepEqual(actions(calls), []);
});

test("run leaves closed, draft and maintainers' pull requests alone", async () => {
  for (const [fields, permission] of [
    [{ body: "", state: "closed" }, "read"],
    [{ body: "", draft: true }, "read"],
    [{ body: "" }, "admin"],
  ]) {
    const { api, calls } = fakeApi(fields, permission, []);
    await run({ api, ...target });
    assert.deepEqual(actions(calls), []);
  }
});

test("the REST client sends the token and fails on an error status", async () => {
  const sent = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    sent.push([url, options]);
    return {
      ok: url.endsWith("/ok"),
      status: 404,
      json: async () => ({ done: true }),
      text: async () => '{"message":"Not Found"}',
    };
  };
  try {
    const api = restClient("https://api.example", "secret");
    assert.deepEqual(await api("PATCH", "/ok", { state: "closed" }), { done: true });
    assert.equal(sent[0][1].headers.authorization, "Bearer secret");
    assert.equal(sent[0][1].headers["content-type"], "application/json");
    assert.equal(sent[0][1].body, '{"state":"closed"}');
    await assert.rejects(api("GET", "/missing"), /GET \/missing: 404 .*Not Found/);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("one page of the files API holds every file the gate reads", () => {
  assert.ok(MAX_CHANGED_FILES <= 100);
});

test("every page of open pull requests is read", async () => {
  const pages = { 1: Array(100).fill({ number: 1 }), 2: [{ number: 2 }] };
  const api = async (_method, path) => pages[new URL(path, "https://x").searchParams.get("page")];
  assert.equal((await openPullRequests(api, "owner/repo")).length, 101);
});

test("gateAll checks only pull requests that may be from outside", async () => {
  const checked = [];
  const listed = [
    { number: 7, user: { type: "User" }, author_association: "CONTRIBUTOR" },
    { number: 8, user: { type: "User" }, author_association: "MEMBER" },
    { number: 9, user: { type: "Bot" }, author_association: "NONE" },
    { number: 10, draft: true, user: { type: "User" }, author_association: "NONE" },
  ];
  const api = async (method, path) => {
    if (path.includes("/pulls?")) return listed;
    checked.push(path);
    return { state: "closed" };
  };
  await gateAll({ api, repository: "owner/repo", serverUrl: "https://github.com" });
  assert.deepEqual(checked, [BASE]);
});

test("gateAll goes on after a pull request fails, then fails the run", async () => {
  const checked = [];
  const listed = [7, 8].map((number) => ({
    number,
    user: { type: "User" },
    author_association: "NONE",
  }));
  const api = async (_method, path) => {
    if (path.includes("/pulls?")) return listed;
    checked.push(path);
    if (path.endsWith("/7")) throw new Error("500");
    return { state: "closed" };
  };
  const errors = console.error;
  console.error = () => {};
  try {
    await assert.rejects(
      gateAll({ api, repository: "owner/repo", serverUrl: "https://github.com" }),
      /#7/,
    );
  } finally {
    console.error = errors;
  }
  assert.equal(checked.length, 2);
});

/**
 * Documents a check reads only for their form: no text in them excuses code
 * from it, and whoever adds a limit or a shortcut records it there.
 */
const FORM_ONLY = ["docs/debt.md", "docs/debt"];

test("every document that can excuse code from an xtask check is maintainer only", () => {
  const sources = new URL("../../xtask/src/", import.meta.url);
  const documents = readdirSync(sources, { recursive: true })
    .filter((name) => name.endsWith(".rs"))
    .flatMap((name) => [
      ...readFileSync(new URL(name, sources), "utf8").matchAll(/^\s*(?:pub(?:\([^)]*\))? )?const [A-Z0-9_]+: &str = "((?:docs|\.config)\/[^"]*)";/gm),
    ])
    .map((match) => match[1])
    .filter((path) => !FORM_ONLY.includes(path));
  assert.ok(documents.includes("docs/FOUNDATIONS.md"), documents.join());
  for (const path of documents) {
    assert.ok(isMaintainerOnly(path) || isMaintainerOnly(`${path}/x.md`), path);
  }
});
