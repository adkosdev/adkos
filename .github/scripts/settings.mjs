// Compares the settings of the repository on GitHub that its files take for
// granted with what GitHub has. A file cannot carry these settings, so
// without this a setting that is missing or changed goes unseen.
import { restClient } from "./contribution-gate.mjs";

/** The app GitHub Actions reports its checks as, so no other can pass for them. */
const GITHUB_ACTIONS = 15368;

/** The part of the rules in force on `main` with the type `type`. */
const rule = (type) => (rules) => rules.filter((each) => each.type === type).map((each) => each.parameters ?? {});

/**
 * Each setting: its name, why the repository needs it, the path that answers
 * for it below `/repos/<owner>/<name>`, what to pick from the answer, and the
 * value expected, compared by `holds`.
 */
export const SETTINGS = [
  {
    name: "property github-codeql-config-file",
    why: "without it code scanning ignores .github/codeql/config.yml and reports the keys of the tests",
    path: "/properties/values",
    pick: (values) => values.find((each) => each.property_name === "github-codeql-config-file")?.value,
    expected: "./.github/codeql/config.yml",
  },
  {
    name: "main cannot be deleted",
    why: "the history of the project is there",
    path: "/rules/branches/main",
    pick: rule("deletion"),
    expected: [{}],
  },
  {
    name: "main cannot be force-pushed",
    why: "a commit on main stays there",
    path: "/rules/branches/main",
    pick: rule("non_fast_forward"),
    expected: [{}],
  },
  {
    name: "main has a linear history",
    why: "each pull request is one commit",
    path: "/rules/branches/main",
    pick: rule("required_linear_history"),
    expected: [{}],
  },
  {
    name: "main changes only by pull request",
    why: "a direct push would skip every check",
    path: "/rules/branches/main",
    pick: rule("pull_request"),
    expected: [{}],
  },
  {
    name: "main requires ci-fast and ci-full",
    why: "a pull request with a failed check must not merge",
    path: "/rules/branches/main",
    pick: rule("required_status_checks"),
    expected: [
      {
        required_status_checks: [
          { context: "ci-fast", integration_id: GITHUB_ACTIONS },
          { context: "ci-full", integration_id: GITHUB_ACTIONS },
        ],
      },
    ],
  },
  {
    name: "main has a merge queue",
    why: "ci-full runs whole only there, on the tree that lands on main",
    path: "/rules/branches/main",
    pick: rule("merge_queue"),
    expected: [{ merge_method: "SQUASH", grouping_strategy: "ALLGREEN" }],
  },
  {
    name: "private vulnerability reporting",
    why: "SECURITY.md sends reports there",
    path: "/private-vulnerability-reporting",
    pick: (answer) => answer.enabled,
    expected: true,
  },
  {
    name: "squash messages",
    why: "CONTRIBUTING.md promises that a merge keeps the message and the sign-off of every commit",
    path: "",
    pick: (answer) => answer.squash_merge_commit_message,
    expected: "COMMIT_MESSAGES",
  },
  {
    name: "discussions",
    why: "README.md and CONTRIBUTING.md send questions there",
    path: "",
    pick: (answer) => answer.has_discussions,
    expected: true,
  },
];

/** Whether `actual` holds everything in `expected`: an object or a list may hold more, a list in any order. */
export function holds(actual, expected) {
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && expected.every((each) => actual.some((item) => holds(item, each)));
  }
  if (expected !== null && typeof expected === "object") {
    return (
      actual !== null &&
      typeof actual === "object" &&
      Object.entries(expected).every(([key, value]) => holds(actual[key], value))
    );
  }
  return actual === expected;
}

/** What is wrong with `setting`, or nothing if it is as expected. One that cannot be read is wrong too. */
async function problem(api, repository, { path, pick, expected }) {
  let actual;
  try {
    actual = pick(await api("GET", `/repos/${repository}${path}`));
  } catch (error) {
    return `cannot be read: ${error.message}`;
  }
  if (holds(actual, expected)) return undefined;
  return `expected ${JSON.stringify(expected)}, found ${JSON.stringify(actual) ?? "nothing"}`;
}

/** Checks every setting, and returns the report and how many are wrong. */
export async function check({ api, repository, settings = SETTINGS }) {
  const lines = ["## Settings the repository relies on", ""];
  let wrong = 0;
  for (const setting of settings) {
    const found = await problem(api, repository, setting);
    if (found) wrong += 1;
    lines.push(found ? `- WRONG: ${setting.name}: ${found}; ${setting.why}` : `- ok: ${setting.name}`);
  }
  return { text: lines.join("\n"), wrong };
}

/** The entry point of the workflow, which passes everything in the environment. */
export async function main(env = process.env) {
  const { text, wrong } = await check({
    api: restClient(env.GITHUB_API_URL, env.GITHUB_TOKEN),
    repository: env.GITHUB_REPOSITORY,
  });
  console.log(text);
  if (wrong > 0) process.exitCode = 1;
}
