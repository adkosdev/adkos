/**
 * The minimum a pull request from outside the project must meet before
 * anyone reads it, as CONTRIBUTING.md states. The workflow
 * `contribution-gate.yml` closes a pull request that misses it.
 */

import { externalProblem } from "./sign-off.mjs";

/** Lines a pull request may add and delete. */
export const MAX_CHANGED_LINES = 500;

/**
 * Files a pull request may touch before it is too large to list. At most 100,
 * so that one page of the files API lists them all.
 */
export const MAX_CHANGED_FILES = 50;

/** Commits the API lists for a pull request; a longer one is not checked. */
export const MAX_COMMITS = 250;

/** Characters the "What and why" section needs once its comments are gone. */
export const MIN_DESCRIPTION = 40;

const MAINTAINER_ROLES = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const MAINTAINER_PERMISSIONS = new Set(["admin", "maintain", "write"]);
/**
 * Files only the project changes, because they decide what CI checks, how
 * the code is built, or which crates it trusts. A change from outside here
 * could weaken a check in the very pull request it lets through, or bring in
 * a crate nobody chose: a new crate is proposed in an issue first. A
 * document an `xtask` check reads is named by a `const` in `xtask/src`, and
 * a test keeps every such document in this list, because its text can
 * excuse code from the check (a guarantee marked planned, a constant listed
 * as no limit).
 */
export const MAINTAINER_ONLY = [
  /^\.github\//,
  /^xtask\//,
  /(^|\/)\.cargo\//,
  /(^|\/)supply-chain\//,
  /(^|\/)Cargo\.(toml|lock)$/,
  /^(?!.*\/src\/).*(^|\/)build\.rs$/,
  /\.ld$/,
  /(^|\/)\.?(deny|clippy|rustfmt)\.toml$/,
  /(^|\/)rust-toolchain(\.toml)?$/,
  /^\.config\//,
  /(^|\/)\.gitattributes$/,
  /^docs\/(FOUNDATIONS|guarantees|limits|naming)\.md$/,
  /^docs\/guarantees\//,
];

/** Whether only the project may change `path`. */
export function isMaintainerOnly(path) {
  return MAINTAINER_ONLY.some((pattern) => pattern.test(path));
}

/**
 * Whether the gate applies: not a maintainer, not a bot such as Dependabot.
 * `permission` is the author's permission on the repository, because members
 * whose membership is private show as `CONTRIBUTOR` or `NONE`.
 */
export function isExternal(pr, permission) {
  return (
    pr.user.type !== "Bot" &&
    !MAINTAINER_ROLES.has(pr.author_association) &&
    !MAINTAINER_PERMISSIONS.has(permission)
  );
}

/** The text of the template's "What and why" section, without its comments. */
export function whatAndWhy(body) {
  const text = (body ?? "").replace(/<!--[\s\S]*?-->/g, "");
  const sections = text.split(/^##[ \t]+/m);
  const section = sections.find((part) => /^what and why[ \t]*(\r?\n|$)/i.test(part));
  return (section ?? "").replace(/^.*/, "").trim();
}

/** Lines added and deleted. */
export function changedLines(files) {
  return files.reduce((sum, file) => sum + file.additions + file.deletions, 0);
}

/**
 * The rules the pull request breaks, empty when it may be reviewed. `commits`
 * are those of the GitHub API, each signed off by its author as
 * `sign-off.mjs` states.
 */
export function problems(pr, files, commits = []) {
  const found = [];
  if (whatAndWhy(pr.body).length < MIN_DESCRIPTION) {
    found.push(
      `The "What and why" section of the template is missing or shorter than ${MIN_DESCRIPTION} characters.`,
    );
  }
  if (pr.changed_files > MAX_CHANGED_FILES || changedLines(files) > MAX_CHANGED_LINES) {
    found.push(
      `It changes more than ${MAX_CHANGED_LINES} lines or ${MAX_CHANGED_FILES} files. ` +
        "Split it, or open an issue first to agree on a larger change.",
    );
  }
  const paths = files.flatMap((file) => [file.filename, file.previous_filename ?? ""]);
  const kept = paths.filter(isMaintainerOnly);
  if (kept.length > 0) {
    found.push(
      `It changes files that decide how the code is checked, built or which crates it trusts (${[...new Set(kept)].map((path) => `\`${path}\``).join(", ")}). ` +
        "Open an issue instead, above all to propose a new crate.",
    );
  }
  if (pr.commits > MAX_COMMITS) {
    found.push(`It has more than ${MAX_COMMITS} commits, which cannot all be checked. Squash them.`);
  }
  for (const commit of commits) {
    const problem = externalProblem({
      sha: commit.sha,
      authorEmail: commit.commit.author?.email,
      message: commit.commit.message,
    });
    if (problem) found.push(problem);
  }
  return found;
}

/** The comment left on a pull request closed by the gate. */
export function closingComment(found, contributingUrl) {
  return [
    "Thank you for the pull request. It was closed automatically because it does not",
    `meet the minimum in [CONTRIBUTING.md](${contributingUrl}):`,
    "",
    ...found.map((problem) => `- ${problem}`),
    "",
    "You are welcome to open a new pull request that meets it.",
  ].join("\n");
}

/**
 * Checks pull request `number` and closes it if it misses the minimum. `api(method, path, body)` calls the GitHub REST API and
 * returns the parsed answer.
 */
export async function run({ api, repository, number, serverUrl }) {
  const pr = await api("GET", `/repos/${repository}/pulls/${number}`);
  if (pr.state !== "open" || pr.draft) return;
  const access = await api("GET", `/repos/${repository}/collaborators/${pr.user.login}/permission`);
  if (!isExternal(pr, access.permission)) return;
  const files =
    pr.changed_files > MAX_CHANGED_FILES
      ? []
      : await api("GET", `/repos/${repository}/pulls/${number}/files?per_page=100`);
  const commits = await pullRequestCommits(api, repository, number);
  const found = problems(pr, files, commits);
  if (found.length === 0) return;
  const url = `${serverUrl}/${repository}/blob/${pr.base.ref}/CONTRIBUTING.md`;
  await api("POST", `/repos/${repository}/issues/${number}/comments`, {
    body: closingComment(found, url),
  });
  await api("PATCH", `/repos/${repository}/pulls/${number}`, { state: "closed" });
}

/** The commits of pull request `number`: at most `MAX_COMMITS`. */
export async function pullRequestCommits(api, repository, number) {
  const all = [];
  for (let page = 1; page <= MAX_COMMITS / 100 + 1; page++) {
    const batch = await api("GET", `/repos/${repository}/pulls/${number}/commits?per_page=100&page=${page}`);
    all.push(...batch);
    if (batch.length < 100) break;
  }
  return all;
}

/** A GitHub REST API client for `run`, authenticated with `token`. */
export function restClient(apiUrl, token) {
  return async (method, path, body) => {
    const response = await fetch(apiUrl + path, {
      method,
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "user-agent": "contribution-gate",
        "x-github-api-version": "2022-11-28",
      },
      body: body && JSON.stringify(body),
    });
    if (!response.ok) {
      throw new Error(`${method} ${path}: ${response.status} ${await response.text()}`);
    }
    return response.json();
  };
}

/** The open pull requests of `repository`, all pages. */
export async function openPullRequests(api, repository) {
  const all = [];
  for (let page = 1; ; page++) {
    const batch = await api("GET", `/repos/${repository}/pulls?state=open&per_page=100&page=${page}`);
    all.push(...batch);
    if (batch.length < 100) return all;
  }
}

/**
 * Runs the gate on every open pull request that is not a draft and may be from
 * outside the project. A failure on one pull request does not stop the others;
 * the run fails at the end if any did.
 */
export async function gateAll({ api, repository, serverUrl }) {
  const candidates = (await openPullRequests(api, repository)).filter(
    (pr) => !pr.draft && isExternal(pr),
  );
  const failed = [];
  for (const pr of candidates) {
    try {
      await run({ api, repository, number: pr.number, serverUrl });
    } catch (error) {
      console.error(`#${pr.number}: ${error.message}`);
      failed.push(pr.number);
    }
  }
  if (failed.length > 0) {
    throw new Error(`the gate failed on ${failed.map((n) => `#${n}`).join(", ")}`);
  }
}

/** The entry point of the workflow, which passes everything in the environment. */
export async function main(env = process.env) {
  await gateAll({
    api: restClient(env.GITHUB_API_URL, env.GITHUB_TOKEN),
    repository: env.GITHUB_REPOSITORY,
    serverUrl: env.GITHUB_SERVER_URL,
  });
}
