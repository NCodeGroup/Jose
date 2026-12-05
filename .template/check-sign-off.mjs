// Checks that every commit in an outside contributor's pull request carries a Signed-off-by: line naming its author,
// which certifies the Developer Certificate of Origin (the template's ADR-0053). .github/workflows/sign-off.yml runs
// it, only where the contributions answer is open. An outside contributor is an author whose association with the
// repository is not OWNER, MEMBER or COLLABORATOR, and isn't a bot: their pull requests pass with no read. A merge
// commit, such as one that brings the base branch in, is the merger's, and is skipped.
//
// It reads the pull request's commits through the REST API with the job's read-only token, page by page: GitHub lists
// at most 250 commits for a pull request, and a pull request with more is refused, so nothing is passed unread. A line
// matches when its email is the commit author's, compared without regard to case, the way git and the DCO check it.
// Node.js built-ins only: it runs on the runner's own Node.js, in any project's stack.

import { pathToFileURL } from 'node:url';

const INSIDERS = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const PAGE_SIZE = 100;
const GITHUB_LIMIT = 250;

// The Signed-off-by: emails a commit message carries, lower-cased.
export function signOffEmails(message) {
  const emails = [];
  for (const line of String(message ?? '').split(/\r?\n/)) {
    const match = /^Signed-off-by:\s*[^<\r\n]*<([^>\r\n]+)>\s*$/i.exec(line.trim());
    if (match) emails.push(match[1].trim().toLowerCase());
  }
  return emails;
}

// Reads every commit of the pull request, or throws with the reason a page couldn't be read.
export async function readCommits({ repository, pullRequest, token, apiUrl = 'https://api.github.com', fetchImpl = fetch }) {
  const commits = [];
  for (let page = 1; ; page++) {
    const url = `${apiUrl}/repos/${repository}/pulls/${pullRequest}/commits?per_page=${PAGE_SIZE}&page=${page}`;
    const response = await fetchImpl(url, {
      headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`, 'X-GitHub-Api-Version': '2022-11-28' },
    });
    if (!response.ok) throw new Error(`couldn't read the pull request's commits: HTTP ${response.status}`);
    let items;
    try {
      items = await response.json();
    } catch {
      throw new Error("couldn't read the pull request's commits: an answer that is not JSON");
    }
    if (!Array.isArray(items)) throw new Error("couldn't read the pull request's commits: the answer is not a list");
    commits.push(...items);
    if (items.length < PAGE_SIZE) break;
  }
  if (commits.length >= GITHUB_LIMIT) {
    throw new Error(`the pull request has ${GITHUB_LIMIT} commits or more, more than GitHub lists, so they can't all be read; split it`);
  }
  return commits;
}

// Judges the pull request. Returns { ok, lines }: the lines say what passed or which commits lack a sign-off and how
// to add one.
export async function checkSignOff({ repository, pullRequest, association, authorType, base, token, apiUrl, fetchImpl }) {
  if (authorType === 'Bot') return { ok: true, lines: ['The pull request was opened by a bot: no sign-off is asked.'] };
  if (INSIDERS.has(String(association ?? '').toUpperCase())) {
    return { ok: true, lines: [`The author's association is ${association}: a collaborator signs off nothing (ADR-0053).`] };
  }
  const commits = await readCommits({ repository, pullRequest, token, apiUrl, fetchImpl });
  const missing = [];
  let checked = 0;
  for (const commit of commits) {
    if ((commit.parents ?? []).length > 1) continue;
    checked++;
    const author = commit.commit?.author ?? {};
    const email = String(author.email ?? '').trim().toLowerCase();
    if (!email || !signOffEmails(commit.commit?.message).includes(email)) {
      const subject = String(commit.commit?.message ?? '').split(/\r?\n/)[0];
      missing.push(`${String(commit.sha ?? '').slice(0, 7)} ${subject} (author ${author.name ?? '?'} <${author.email ?? '?'}>)`);
    }
  }
  if (!missing.length) return { ok: true, lines: [`Every commit (${checked}) carries a Signed-off-by: line naming its author.`] };
  return {
    ok: false,
    lines: [
      `${missing.length} of ${checked} commits carry no Signed-off-by: line naming their author:`,
      ...missing.map((line) => `  ${line}`),
      'Signing off certifies the Developer Certificate of Origin (https://developercertificate.org), as CONTRIBUTING.md asks.',
      `Add the lines with: git rebase --signoff ${base ? `origin/${base}` : '<base>'}, then push with --force-with-lease.`,
    ],
  };
}

// Run by the workflow: reads its inputs from the environment and exits 1 when a commit lacks a sign-off or the commits
// can't be read.
async function main() {
  const env = process.env;
  try {
    const result = await checkSignOff({
      repository: env.REPOSITORY,
      pullRequest: env.PULL_REQUEST,
      association: env.AUTHOR_ASSOCIATION,
      authorType: env.AUTHOR_TYPE,
      base: env.BASE_REF,
      token: env.GITHUB_TOKEN,
      apiUrl: env.GITHUB_API_URL || undefined,
    });
    for (const line of result.lines) console.log(line);
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    console.log(`Sign-off check failed: ${error.message}`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
