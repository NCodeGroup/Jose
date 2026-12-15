// Copyright (c) 2026 Marcin Polewski
// SPDX-License-Identifier: MIT

// Checks that every commit in an outside contributor's pull request carries a Signed-off-by: line naming its author,
// which certifies the Developer Certificate of Origin (the template's ADR-0053). .github/workflows/sign-off.yml runs
// it, only where the contributions answer is open. An outside contributor is an author whose association with the
// repository is not OWNER, MEMBER or COLLABORATOR, whose permission on it, read when the check runs, is neither write,
// maintain nor admin, and who isn't a bot. The pull request event reports an organization member whose membership is
// private as CONTRIBUTOR, so the association alone doesn't settle it. A merge commit is checked like any other: the
// contributor made it, and it can carry a change of their own.
//
// It reads the pull request's commits through the REST API with the job's read-only token, page by page: GitHub lists
// at most 250 commits for a pull request, and a pull request with more is refused, so nothing is passed unread. A line
// matches when its email is the commit author's, compared without regard to case, the way git and the DCO check it.
// Each attempt of a read gets 15 seconds. A retry is of a connection failure, a timeout or a 408, 429 or server error:
// there are four attempts in all, after a growing delay or the Retry-After the answer names, and then the check fails.
// The attempts of all reads stop together four minutes after the check starts.
// Node.js built-ins only: it runs on the runner's own Node.js, in any project's stack.

import { pathToFileURL } from 'node:url';

const INSIDERS = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const WRITERS = new Set(['admin', 'maintain', 'write']);
const PAGE_SIZE = 100;
const GITHUB_LIMIT = 250;
const ATTEMPTS = 4;
const TIMEOUT_MS = 15000;
const BASE_DELAY_MS = 1000;
const MAX_DELAY_MS = 30000;
// The time all of a check's reads share, so that together they stay inside the job's 5-minute limit; a retry that
// names its own deadline overrides it.
const BUDGET_MS = 240000;
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The Signed-off-by: emails a commit message carries, lower-cased.
export function signOffEmails(message) {
  const emails = [];
  for (const line of String(message ?? '').split(/\r?\n/)) {
    const match = /^Signed-off-by:\s*[^<\r\n]*<([^>\r\n]+)>\s*$/i.exec(line.trim());
    if (match) emails.push(match[1].trim().toLowerCase());
  }
  return emails;
}

// The milliseconds a Retry-After value (whole seconds or an HTTP date) asks for, capped, or undefined when it names
// none.
function retryAfterMs(value) {
  if (value === undefined || value === null || String(value).trim() === '') return undefined;
  const text = String(value).trim();
  if (/^\d+$/.test(text)) return Math.min(Number(text) * 1000, MAX_DELAY_MS);
  const time = Date.parse(text);
  if (Number.isNaN(time)) return undefined;
  return Math.min(Math.max(0, time - Date.now()), MAX_DELAY_MS);
}

// The delay before retry number attempt: it doubles each time, with jitter.
function backoff(attempt, random) {
  return Math.round(BASE_DELAY_MS * 2 ** (attempt - 1) * (0.5 + random()));
}

// Fetches with a timeout per attempt, retrying a thrown error, a 408, a 429 and a 5xx answer, four attempts in all. A
// retry that would wait past the deadline (milliseconds since the epoch) isn't made: that attempt is the last.
export async function fetchWithRetry(
  url,
  init,
  { fetchImpl = fetch, sleep = wait, random = Math.random, timeoutMs = TIMEOUT_MS, deadline = Infinity } = {},
) {
  for (let attempt = 1; ; attempt++) {
    const signal = AbortSignal.timeout(Math.min(timeoutMs, Math.max(1, deadline - Date.now())));
    let response;
    let delay;
    try {
      response = await fetchImpl(url, { ...init, signal });
    } catch (error) {
      delay = backoff(attempt, random);
      if (attempt >= ATTEMPTS || Date.now() + delay >= deadline) {
        if (error?.name === 'TimeoutError') {
          throw new Error(`no answer within ${timeoutMs / 1000} seconds`, { cause: error });
        }
        throw error;
      }
      await sleep(delay);
      continue;
    }
    const retryable = response.status === 408 || response.status === 429 || (response.status >= 500 && response.status <= 599);
    if (!retryable || attempt >= ATTEMPTS) return response;
    delay = retryAfterMs(response.headers?.get?.('retry-after')) ?? backoff(attempt, random);
    if (Date.now() + delay >= deadline) return response;
    await sleep(delay);
  }
}

// Reads one GitHub API answer as JSON, or throws `couldn't read <what>: <reason>`.
async function githubGet(url, { token, what, fetchImpl, retry }) {
  const headers = { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`, 'X-GitHub-Api-Version': '2022-11-28' };
  let response;
  try {
    response = await fetchWithRetry(url, { headers }, { fetchImpl, ...retry });
  } catch (error) {
    throw new Error(`couldn't read ${what}: ${error.message}`, { cause: error });
  }
  if (!response.ok) throw new Error(`couldn't read ${what}: HTTP ${response.status}`);
  try {
    return await response.json();
  } catch (error) {
    throw new Error(`couldn't read ${what}: an answer that is not JSON`, { cause: error });
  }
}

// Reads every commit of the pull request, or throws with the reason a page couldn't be read.
export async function readCommits({ repository, pullRequest, token, apiUrl = 'https://api.github.com', fetchImpl = fetch, retry }) {
  const commits = [];
  for (let page = 1; ; page++) {
    const url = `${apiUrl}/repos/${repository}/pulls/${pullRequest}/commits?per_page=${PAGE_SIZE}&page=${page}`;
    const items = await githubGet(url, { token, what: "the pull request's commits", fetchImpl, retry });
    if (!Array.isArray(items)) throw new Error("couldn't read the pull request's commits: the answer is not a list");
    commits.push(...items);
    if (items.length < PAGE_SIZE) break;
  }
  if (commits.length >= GITHUB_LIMIT) {
    throw new Error(`the pull request has ${GITHUB_LIMIT} commits or more, more than GitHub lists, so they can't all be read; split it`);
  }
  return commits;
}

// Reads the author's permission on the repository, lower-cased, or throws with the reason it couldn't be read.
export async function readAccess({ repository, author, token, apiUrl = 'https://api.github.com', fetchImpl = fetch, retry }) {
  if (!author) throw new Error("couldn't read the author's access: the pull request names no author");
  const url = `${apiUrl}/repos/${repository}/collaborators/${encodeURIComponent(author)}/permission`;
  const answer = await githubGet(url, { token, what: "the author's access", fetchImpl, retry });
  if (typeof answer?.permission !== 'string') throw new Error("couldn't read the author's access: the answer names no permission");
  return answer.permission.toLowerCase();
}

// Judges the pull request. Returns { ok, lines }: the lines say what passed or which commits lack a sign-off and how
// to add one.
export async function checkSignOff({ repository, pullRequest, association, author, authorType, base, token, apiUrl, fetchImpl, retry }) {
  if (authorType === 'Bot') return { ok: true, lines: ['The pull request was opened by a bot: no sign-off is asked.'] };
  if (INSIDERS.has(String(association ?? '').toUpperCase())) {
    return { ok: true, lines: [`The author's association is ${association}: a collaborator signs off nothing (ADR-0053).`] };
  }
  const reads = { deadline: Date.now() + BUDGET_MS, ...retry };
  const access = await readAccess({ repository, author, token, apiUrl, fetchImpl, retry: reads });
  if (WRITERS.has(access)) {
    return { ok: true, lines: [`The author has ${access} access: a collaborator signs off nothing (ADR-0053).`] };
  }
  const commits = await readCommits({ repository, pullRequest, token, apiUrl, fetchImpl, retry: reads });
  const missing = [];
  let checked = 0;
  for (const commit of commits) {
    checked++;
    const commitAuthor = commit.commit?.author ?? {};
    const email = String(commitAuthor.email ?? '').trim().toLowerCase();
    if (!email || !signOffEmails(commit.commit?.message).includes(email)) {
      const subject = String(commit.commit?.message ?? '').split(/\r?\n/)[0];
      missing.push(`${String(commit.sha ?? '').slice(0, 7)} ${subject} (author ${commitAuthor.name ?? '?'} <${commitAuthor.email ?? '?'}>)`);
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
      author: env.AUTHOR_LOGIN,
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
