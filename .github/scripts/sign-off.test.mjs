import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { externalProblem, gitCommits, isPerson, projectProblem, signOffs } from "./sign-off.mjs";

const PERSON = "Signed-off-by: Ada Lovelace <ada@example.org>";

test("sign-offs are read from the message's trailer lines", () => {
  assert.deepEqual(signOffs(`Fix it\n\n${PERSON}\r\nsigned-off-by:Bo <BO@Example.org>`), [
    { name: "Ada Lovelace", email: "ada@example.org" },
    { name: "Bo", email: "bo@example.org" },
  ]);
  assert.deepEqual(signOffs("Mention Signed-off-by: A <a@b.c> mid-line"), []);
  assert.deepEqual(signOffs("Signed-off-by: A <not an address>"), []);
  assert.deepEqual(signOffs("Signed-off-by: Eve <eve@x.org> <ada@x.org>"), []);
  assert.deepEqual(signOffs(null), []);
});

test("bots and coding assistants are not people", () => {
  for (const email of [
    "noreply@anthropic.com",
    "dependabot[bot]@users.noreply.github.com",
    "198982749+Copilot@users.noreply.github.com",
    "noreply@github.com",
  ]) {
    assert.equal(isPerson({ name: "X", email: email.toLowerCase() }), false, email);
  }
  assert.equal(isPerson({ name: "", email: "ada@example.org" }), false);
  assert.equal(isPerson({ name: "Ada", email: "1+ada@users.noreply.github.com" }), true);
});

test("an outside commit is signed off by its own author", () => {
  const commit = { sha: "a".repeat(40), authorEmail: "Ada@example.org", message: `Fix\n\n${PERSON}` };
  assert.equal(externalProblem(commit), null);
  assert.match(externalProblem({ ...commit, authorEmail: "eve@example.org" }), /eve@example\.org/);
  assert.match(externalProblem({ ...commit, message: "Fix" }), /no `Signed-off-by`/);
  const machine = { ...commit, authorEmail: "noreply@anthropic.com", message: "Fix\n\nSigned-off-by: Claude <noreply@anthropic.com>" };
  assert.notEqual(externalProblem(machine), null);
});

test("a pull request of the project needs one person's sign-off outside merges", () => {
  const signed = { parentCount: 1, message: `Fix\n\n${PERSON}` };
  const plain = { parentCount: 1, message: "Fix" };
  const merge = { parentCount: 2, message: `Merge main\n\n${PERSON}` };
  assert.equal(projectProblem([plain, signed]), null);
  assert.notEqual(projectProblem([plain, merge]), null);
  assert.notEqual(projectProblem([{ parentCount: 1, message: "Fix\n\nSigned-off-by: Claude <noreply@anthropic.com>" }]), null);
  assert.notEqual(projectProblem([]), null);
});

test("commits are read from git with their parents and message", () => {
  const dir = mkdtempSync(join(tmpdir(), "sign-off-"));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
  git("init", "-q");
  const identity = ["-c", "user.name=Ada", "-c", "user.email=ada@example.org"];
  git(...identity, "commit", "-q", "--allow-empty", "-m", "base");
  const base = git("rev-parse", "HEAD");
  git(...identity, "commit", "-q", "--allow-empty", "-m", "one", "-m", PERSON);
  git(...identity, "commit", "-q", "--allow-empty", "-m", "two\x1e\n\nbody");
  const commits = gitCommits(base, "HEAD", dir);
  assert.equal(commits.length, 2);
  assert.equal(commits[1].message.trim(), `one\n\n${PERSON}`);
  assert.equal(commits[1].authorEmail, "ada@example.org");
  assert.equal(commits[0].parentCount, 1);
  assert.equal(commits[0].message.trim(), "two\x1e\n\nbody");
  assert.deepEqual(gitCommits("HEAD", "HEAD", dir), []);
  assert.equal(projectProblem(commits), null);
});
