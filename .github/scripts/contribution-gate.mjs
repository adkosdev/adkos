/**
 * The minimum a pull request from outside the project must meet before
 * anyone reads it, as CONTRIBUTING.md states. The workflow
 * `contribution-gate.yml` closes a pull request that misses it.
 */

/** Lines a pull request may add and delete, lock files and audits aside. */
export const MAX_CHANGED_LINES = 500;

/** Files a pull request may touch before it is too large to list. */
export const MAX_CHANGED_FILES = 50;

/** Characters the "What and why" section needs once its comments are gone. */
export const MIN_DESCRIPTION = 40;

const MAINTAINER_ROLES = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const GENERATED = [/(^|\/)Cargo\.lock$/, /^supply-chain\//];
const MAINTAINER_ONLY = /^\.github\//;

/** Whether the gate applies: not a maintainer, not a bot such as Dependabot. */
export function isExternal(pr) {
  return pr.user.type !== "Bot" && !MAINTAINER_ROLES.has(pr.author_association);
}

/** The text of the template's "What and why" section, without its comments. */
export function whatAndWhy(body) {
  const text = (body ?? "").replace(/<!--[\s\S]*?-->/g, "");
  const section = text.split(/^## /m).find((part) => part.startsWith("What and why"));
  return (section ?? "").slice("What and why".length).trim();
}

/** Lines added and deleted, without generated files. */
export function changedLines(files) {
  return files
    .filter((file) => !GENERATED.some((pattern) => pattern.test(file.filename)))
    .reduce((sum, file) => sum + file.additions + file.deletions, 0);
}

/** The rules the pull request breaks, empty when it may be reviewed. */
export function problems(pr, files) {
  const found = [];
  if (whatAndWhy(pr.body).length < MIN_DESCRIPTION) {
    found.push('The "What and why" section of the template is missing or empty.');
  }
  if (pr.changed_files > MAX_CHANGED_FILES || changedLines(files) > MAX_CHANGED_LINES) {
    found.push(
      `It changes more than ${MAX_CHANGED_LINES} lines or ${MAX_CHANGED_FILES} files. ` +
        "Split it, or open an issue first to agree on a larger change.",
    );
  }
  const paths = files.flatMap((file) => [file.filename, file.previous_filename ?? ""]);
  if (paths.some((path) => MAINTAINER_ONLY.test(path))) {
    found.push("It changes `.github/` (CI and repository settings). Open an issue instead.");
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
