import assert from "node:assert/strict";
import { test } from "node:test";
import {
  DAYS,
  allPages,
  count,
  queuedPullRequest,
  report,
  retriedTest,
  runOf,
  tally,
} from "./weekly-count.mjs";

const REPOSITORY = "owner/name";
const NOW = Date.parse("2026-12-21T04:00:00Z");

/** An API that answers each path with the first entry of `answers` it contains. */
function fakeApi(answers) {
  const asked = [];
  const api = async (method, path) => {
    asked.push(path);
    const found = Object.entries(answers).find(([part]) => path.includes(part));
    assert.ok(found, `unexpected request: ${path}`);
    return found[1];
  };
  return { api, asked };
}

function run(fields) {
  return { status: "completed", conclusion: "success", ...fields };
}

function timingJob(id, runId, annotations) {
  return {
    id,
    details_url: `https://example/owner/name/actions/runs/${runId}/job/${id}`,
    output: { annotations_count: annotations },
  };
}

test("a check run names its workflow run in the address of its page", () => {
  assert.equal(runOf(timingJob(20, 2, 0)), 2);
  assert.equal(runOf({ details_url: null }), null);
});

test("a list is read to its last page", async () => {
  const full = Array.from({ length: 100 }, (_, index) => index);
  const pagesAsked = [];
  const api = async (method, path) => {
    pagesAsked.push(path);
    return path.endsWith("page=1") ? full : [100];
  };
  assert.equal((await allPages(api, "/list?state=open")).length, 101);
  assert.deepEqual(pagesAsked, [
    "/list?state=open&per_page=100&page=1",
    "/list?state=open&per_page=100&page=2",
  ]);
});

test("a merge queue branch names its pull request and no other branch does", () => {
  assert.equal(queuedPullRequest("gh-readonly-queue/main/pr-886-4ee32b8b822884c7"), 886);
  assert.equal(queuedPullRequest("main"), null);
  assert.equal(queuedPullRequest("pr-886-4ee32b8b"), null);
  assert.equal(queuedPullRequest(undefined), null);
});

test("a retried warning names its test before the first colon", () => {
  assert.equal(retriedTest("seal_takes_the_same_time: t = 5.10, then 1.20 (limit 4.5)"), "seal_takes_the_same_time");
});

test("a tally puts the most frequent first and breaks ties by name", () => {
  assert.deepEqual(tally(["b", "a", "c", "c"]), [
    ["c", 2],
    ["a", 1],
    ["b", 1],
  ]);
});

test("the count looks back a week and reports repeats and queue failures", async () => {
  const { api, asked } = fakeApi({
    "event=merge_group": {
      workflow_runs: [
        run({ id: 1, event: "merge_group", head_sha: "aaa", conclusion: "failure",
          head_branch: "gh-readonly-queue/main/pr-12-aaa", html_url: "https://example/runs/1" }),
        run({ id: 2, event: "merge_group", head_sha: "bbb",
          head_branch: "gh-readonly-queue/main/pr-13-bbb" }),
      ],
    },
    "event=schedule": {
      workflow_runs: [run({ id: 3, event: "schedule", head_sha: "bbb", conclusion: "failure", head_branch: "main" })],
    },
    "/commits/aaa/check-runs": { check_runs: [timingJob(10, 1, 0)] },
    "/commits/bbb/check-runs": { check_runs: [timingJob(20, 2, 3), timingJob(30, 99, 5)] },
    "/check-runs/20/annotations": [
      { title: "retried", message: "open_is_constant: t = 6.00, then 0.40 (limit 4.5)" },
      { title: "retried", message: "open_is_constant: t = 5.00, then 0.10 (limit 4.5)" },
      { title: "Node.js", message: "a notice from the runner: ignore" },
    ],
    "/actions/runs/1/jobs": {
      jobs: [
        { name: "miri (2/6)", conclusion: "failure" },
        { name: "timing", conclusion: "success" },
        { name: "ci-full", conclusion: "failure" },
      ],
    },
  });

  const text = await count({ api, repository: REPOSITORY, now: NOW });

  assert.equal(DAYS, 7);
  assert.ok(asked[0].includes("created=%3E%3D2026-12-14T04%3A00%3A00.000Z"), asked[0]);
  assert.ok(asked[0].startsWith(`/repos/${REPOSITORY}/actions/workflows/ci-full.yml/runs`), asked[0]);
  assert.equal(asked.filter((path) => path.includes("/commits/bbb/")).length, 1, "a commit is read once");
  assert.ok(!asked.some((path) => path.includes("/check-runs/10/")), "no annotations, no request");
  assert.ok(!asked.some((path) => path.includes("/check-runs/30/")), "a job of a run outside the count is not read");
  assert.ok(!asked.some((path) => path.includes("/actions/runs/3/")), "a scheduled run is no queue failure");
  assert.equal(
    text,
    [
      "## Weekly count since 2026-12-14T04:00:00.000Z",
      "",
      "Runs of ci-full in the merge queue and on the schedule: 3",
      "",
      "### Timing measurements repeated: 2",
      "",
      "- open_is_constant: 2",
      "",
      "### Failed runs in the merge queue: 1",
      "",
      "- miri (2/6): 1",
      "",
      "### Each failed run",
      "",
      "- #12: miri (2/6) (https://example/runs/1)",
      "",
    ].join("\n"),
  );
});

test("a quiet week reports zeros and no empty lists", () => {
  assert.equal(
    report({ since: "2026-12-14T04:00:00.000Z", runs: 0, retried: [], failures: [] }),
    [
      "## Weekly count since 2026-12-14T04:00:00.000Z",
      "",
      "Runs of ci-full in the merge queue and on the schedule: 0",
      "",
      "### Timing measurements repeated: 0",
      "",
      "### Failed runs in the merge queue: 0",
      "",
    ].join("\n"),
  );
});
