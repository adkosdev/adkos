// Counts two signs of tests that do not give the same answer twice, over the
// last week of `ci-full` runs in the merge queue and on the schedule: the
// timing measurements that had to be repeated, which leave a `retried`
// warning on the `timing` job, and the runs that failed in the merge queue,
// where every pull request has already passed `ci-full` once.
import { restClient } from "./contribution-gate.mjs";

/** The days the count looks back. */
export const DAYS = 7;

const DAY_MS = 24 * 60 * 60 * 1000;
const WORKFLOW = "ci-full.yml";
/** The events on which `ci-full` runs its `timing` job; `merge_group` no longer does, but stays for the weeks before. */
const EVENTS = ["merge_group", "schedule"];
const TIMING_JOB = "timing";
const RETRIED = "retried";
/** The job that only gathers the result of the others. */
const GATE_JOB = "ci-full";

/** Every item of a paged list at `path`; `items` picks them out of a page. */
export async function allPages(api, path, items = (page) => page) {
  const all = [];
  for (let page = 1; ; page++) {
    const batch = items(await api("GET", `${path}${path.includes("?") ? "&" : "?"}per_page=100&page=${page}`));
    all.push(...batch);
    if (batch.length < 100) return all;
  }
}

/** The finished runs of `ci-full` on `event` created at or after `since`. */
export async function runsSince(api, repository, event, since) {
  const path = `/repos/${repository}/actions/workflows/${WORKFLOW}/runs?event=${event}&status=completed&created=${encodeURIComponent(`>=${since}`)}`;
  return allPages(api, path, (page) => page.workflow_runs);
}

/** The id of the workflow run a check run belongs to, from the address of its page. */
export function runOf(checkRun) {
  const found = /\/actions\/runs\/(\d+)\//.exec(checkRun.details_url ?? "");
  return found && Number(found[1]);
}

/**
 * The messages of the `retried` warnings on the `timing` jobs of `commit`
 * that belong to one of the runs in `runIds`.
 */
export async function retriedMessages(api, repository, commit, runIds) {
  const path = `/repos/${repository}/commits/${commit}/check-runs?check_name=${TIMING_JOB}&filter=all`;
  const jobs = await allPages(api, path, (page) => page.check_runs);
  const messages = [];
  for (const job of jobs.filter((job) => runIds.has(runOf(job)) && job.output.annotations_count > 0)) {
    const annotations = await allPages(api, `/repos/${repository}/check-runs/${job.id}/annotations`);
    messages.push(...annotations.filter((each) => each.title === RETRIED).map((each) => each.message));
  }
  return messages;
}

/** The number of the pull request a merge queue branch tests, if it is one. */
export function queuedPullRequest(branch) {
  const found = /^gh-readonly-queue\/.+\/pr-(\d+)-[0-9a-f]+$/.exec(branch ?? "");
  return found && Number(found[1]);
}

/** A failed merge queue run: its pull request, its page and the jobs that failed. */
export async function queueFailure(api, repository, run) {
  const jobs = await allPages(api, `/repos/${repository}/actions/runs/${run.id}/jobs`, (page) => page.jobs);
  return {
    pullRequest: queuedPullRequest(run.head_branch),
    url: run.html_url,
    jobs: jobs
      .filter((job) => job.conclusion === "failure" && job.name !== GATE_JOB)
      .map((job) => job.name),
  };
}

/** How many times each of `names` appears, most frequent first, then by name. */
export function tally(names) {
  const counts = new Map();
  for (const name of names) counts.set(name, (counts.get(name) ?? 0) + 1);
  return [...counts].sort(([a, countA], [b, countB]) => countB - countA || (a < b ? -1 : 1));
}

/** The test a `retried` warning names: its message up to the first colon. */
export function retriedTest(message) {
  return message.split(":")[0].trim();
}

/** A list of the report under its heading; nothing follows the heading when it is empty. */
function section(heading, items) {
  return [`### ${heading}`, "", ...items.map((item) => `- ${item}`), ...(items.length > 0 ? [""] : [])];
}

/** The count as Markdown, which also reads well as plain text in a log. */
export function report({ since, runs, retried, failures }) {
  const byJob = tally(failures.flatMap((failure) => failure.jobs)).map(([job, count]) => `${job}: ${count}`);
  const each = failures.map(
    ({ pullRequest, url, jobs }) => `#${pullRequest ?? "?"}: ${jobs.join(", ") || "no failed job"} (${url})`,
  );
  const lines = [
    `## Weekly count since ${since}`,
    "",
    `Runs of ci-full in the merge queue and on the schedule: ${runs}`,
    "",
    ...section(
      `Timing measurements repeated: ${retried.length}`,
      tally(retried.map(retriedTest)).map(([test, count]) => `${test}: ${count}`),
    ),
    ...section(`Failed runs in the merge queue: ${failures.length}`, byJob),
    ...(each.length > 0 ? section("Each failed run", each) : []),
  ];
  return lines.join("\n");
}

/** Gathers the count of the `DAYS` before `now` and returns its report. */
export async function count({ api, repository, now }) {
  const since = new Date(now - DAYS * DAY_MS).toISOString();
  const runs = [];
  for (const event of EVENTS) runs.push(...(await runsSince(api, repository, event, since)));
  const runIds = new Set(runs.map((run) => run.id));
  const retried = [];
  for (const commit of new Set(runs.map((run) => run.head_sha))) {
    retried.push(...(await retriedMessages(api, repository, commit, runIds)));
  }
  const failures = [];
  for (const run of runs.filter((run) => run.event === "merge_group" && run.conclusion === "failure")) {
    failures.push(await queueFailure(api, repository, run));
  }
  return report({ since, runs: runs.length, retried, failures });
}

/** The entry point of the workflow, which passes everything in the environment. */
export async function main(env = process.env, now = Date.now()) {
  const text = await count({
    api: restClient(env.GITHUB_API_URL, env.GITHUB_TOKEN),
    repository: env.GITHUB_REPOSITORY,
    now,
  });
  console.log(text);
  return text;
}
