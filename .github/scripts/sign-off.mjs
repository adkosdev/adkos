/**
 * The Developer Certificate of Origin (https://developercertificate.org/):
 * a person answers for each change by signing it off with a
 * `Signed-off-by: Name <email>` line in the commit message. A model may write
 * the code, but a person signs off: a sign-off from a bot's or a coding
 * assistant's address does not count. See CONTRIBUTING.md.
 *
 * - A pull request from outside the project signs off every commit, merges
 *   included, with the commit author's own address. `contribution-gate.mjs`
 *   checks this from `main`.
 * - A pull request of the project carries a person's sign-off in at least
 *   one commit, so the squashed commit on `main`, which keeps every commit
 *   message, names who answers for it. `ci-fast` checks this with `main()`.
 */

import { execFileSync } from "node:child_process";

/** Addresses of bots and coding assistants, which cannot sign off. */
const MACHINE_ADDRESSES = [
  /\[bot\]@users\.noreply\.github\.com$/i,
  /^(\d+\+)?copilot@users\.noreply\.github\.com$/i,
  /@anthropic\.com$/i,
  /@openai\.com$/i,
  /@cursor\.(com|sh)$/i,
  /^noreply@github\.com$/i,
];

/**
 * Each `Signed-off-by: Name <address>` line in `message`, on any line, as its
 * name and lower-case address.
 */
export function signOffs(message) {
  return [...(message ?? "").matchAll(/^Signed-off-by:[ \t]*([^<>\r\n]*?)[ \t]*<([^<>\s]+@[^<>\s]+)>[ \t]*$/gim)].map(
    ([, name, email]) => ({ name: name.trim(), email: email.toLowerCase() }),
  );
}

/** Whether `signOff` names a person: a name, and an address no machine uses. */
export function isPerson(signOff) {
  return signOff.name.length > 0 && !MACHINE_ADDRESSES.some((pattern) => pattern.test(signOff.email));
}

/**
 * Why commit `commit` of a pull request from outside fails the certificate,
 * or null. `commit` is `{ sha, authorEmail, message }`.
 */
export function externalProblem(commit) {
  const author = (commit.authorEmail ?? "").toLowerCase();
  const own = signOffs(commit.message).filter(
    (signOff) => isPerson(signOff) && signOff.email === author,
  );
  if (own.length > 0) return null;
  return `Commit ${commit.sha.slice(0, 12)} has no \`Signed-off-by\` line from a person with its author's address (${author || "none"}).`;
}

/**
 * Why the commits of a pull request of the project fail, or null: none of
 * them, merges aside, carries a person's sign-off.
 */
export function projectProblem(commits) {
  const own = commits.filter((commit) => commit.parentCount <= 1);
  if (own.some((commit) => signOffs(commit.message).some(isPerson))) return null;
  return "No commit of this pull request carries a `Signed-off-by` line from a person. Add one, for example with `git commit --amend --trailer \"Signed-off-by: Name <email>\"`.";
}

/**
 * The commits from `base` to `head` in the repository at `cwd`. Every field
 * ends in a NUL byte, which no commit message can hold.
 */
export function gitCommits(base, head, cwd = ".") {
  const log = execFileSync("git", ["log", "-z", "--format=%H%x00%P%x00%ae%x00%B", `${base}..${head}`], {
    cwd,
    encoding: "utf8",
  });
  const fields = log.split("\0");
  const commits = [];
  for (let i = 0; i + 4 <= fields.length; i += 4) {
    const [sha, parents, authorEmail, message] = fields.slice(i, i + 4);
    commits.push({ sha, parentCount: parents.split(" ").filter(Boolean).length, authorEmail, message });
  }
  return commits;
}

/** The entry point of `ci-fast` on a pull request: `BASE_SHA` and `HEAD_SHA`. */
export function main(env = process.env) {
  const problem = projectProblem(gitCommits(env.BASE_SHA, env.HEAD_SHA));
  if (problem) {
    console.log(`::error::${problem}`);
    process.exitCode = 1;
  }
}
