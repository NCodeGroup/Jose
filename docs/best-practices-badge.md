# OpenSSF Best Practices Badge

A maintainer registers NCode.Jose at [bestpractices.dev](https://www.bestpractices.dev) and answers the criteria
there, which is the source of truth; this page doesn't copy the answers. It maps the criteria that need a document to
the evidence this repository holds, so registering is answering, not researching.
[best-practices-criteria.md](best-practices-criteria.md), which the template keeps current, maps every criterion of the
three levels to the answer to expect and its evidence, and holds the prompt that registers the project.

## The Badge

```html
<a href="https://www.bestpractices.dev/projects/18198"><img alt="OpenSSF Best Practices"
  src="https://www.bestpractices.dev/projects/18198/badge"></a>
```

OpenSSF Scorecard's CII-Best-Practices check scores the badge level: in progress 2, passing 5, silver 7, gold 10
([ADR-0020](decisions/project-template/0020-github-projects-are-scored-by-openssf-scorecard.md)).

## Toward Silver

The silver criteria that need a document point to these:

| Criteria | Where |
| --- | --- |
| `governance`, `roles_responsibilities` | [GOVERNANCE.md](../GOVERNANCE.md) |
| `code_of_conduct` | [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) |
| `documentation_roadmap` | [ROADMAP.md](../ROADMAP.md) |
| `documentation_architecture` | [architecture.md](architecture.md) |
| `documentation_security`, `assurance_case`, `implement_secure_design` | [assurance-case.md](assurance-case.md) |
| `signed_releases` | [SECURITY.md](../SECURITY.md#verify-a-package) and each GitHub release's `<tag>.intoto.jsonl` |
| Vulnerability response and credit | [SECURITY.md](../SECURITY.md) |
| Coding standards and their enforcement | [CONTRIBUTING.md](../CONTRIBUTING.md), `.editorconfig` and the analyzers in `./build/dod.ps1` |
| Test policy (`test_policy_mandated`) | [CONTRIBUTING.md](../CONTRIBUTING.md), which says that a change that adds or changes behavior adds or updates the automated tests that cover it |
| `dco` | [CONTRIBUTING.md](../CONTRIBUTING.md), which asks each contributor without write access to sign off each commit, and `.github/workflows/sign-off.yml`, whose required `Check sign-off` job checks it |

## Where It Stands

The site shows NCode.Jose, [project 18198](https://www.bestpractices.dev/projects/18198), as in progress. Passing waits
on the passing criteria whose saved answer is `?`: `homepage_url`, `report_url`, `know_secure_design`,
`know_common_errors`, `crypto_call`, `crypto_floss`, `crypto_keylength`, `crypto_working`, `crypto_pfs`, `crypto_random`
and `crypto_weaknesses`. Silver also needs `access_continuity`, a MUST that only a second owner meets.

## Needs a Person

- `access_continuity` (silver MUST): a second owner of the GitHub organization and the nuget.org packages, as
  [GOVERNANCE.md](../GOVERNANCE.md#continuity) says. Silver can't be claimed until there is one.
- `bus_factor` (silver SHOULD, gold MUST): a bus factor of 2 or more, which the same second owner gives.
- `two_person_review` (gold MUST): a second maintainer.
- `contributors_unassociated` (gold MUST): two significant contributors from different organizations.
- `require_2FA` (gold MUST) and `secure_2FA` (gold SHOULD): the GitHub organization requires two-factor authentication, with
  secure methods only, which only an owner can set and confirm.
- `security_review` (gold MUST): a security review in the last five years, recorded in
  [assurance-case.md](assurance-case.md#security-reviews).

## Also Supported

OpenSSF Scorecard runs on every push to `main` and once a week (`.github/workflows/scorecard.yml`), and
each release carries provenance attestations and an SBOM (`.github/workflows/release-provenance.yml`, which
`publish.yml` calls,
[ADR-0151](decisions/project-template/0151-release-follow-ups-are-jobs-publish-calls.md)).
