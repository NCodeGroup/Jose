<!-- template:readme-header -->
<p align="center">
  <img src="NCodeGroup.png" alt="NCode Group" width="96" height="96">
</p>

<h1 align="center">NCode.Jose</h1>

<p align="center">
  JOSE for .NET with post-quantum ML-DSA signatures (FIPS 204): JWS signing, JWE encryption, JWT issuance and validation, JWK, SD-JWT, COSE and CWT, over a key model whose private key material stays encrypted in memory.
</p>

<p align="center">
  <a href="https://www.nuget.org/packages/NCode.Jose/"><img alt="NuGet version" src="https://img.shields.io/nuget/v/NCode.Jose?logo=nuget"></a>
  <a href="https://www.nuget.org/packages/NCode.Jose/"><img alt="NuGet downloads" src="https://img.shields.io/nuget/dt/NCode.Jose?logo=nuget"></a>
  <a href="https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.nuget.org/packages/NCode.Jose#supportedframeworks-body-tab"><img alt="Target framework" src="https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose%2FNCode.Jose.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4"></a>
  <a href="https://jose.ncode.io/"><img alt="Documentation" src="https://img.shields.io/badge/docs-jose.ncode.io-512BD4"></a>
  <a href="LICENSE.txt"><img alt="License" src="https://img.shields.io/github/license/NCodeGroup/Jose"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NCodeGroup/Jose"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/NCodeGroup/Jose/badge"></a>
  <a href="https://www.bestpractices.dev/projects/18198"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18198/badge"></a>
</p>
<!-- /template:readme-header -->

**Post-quantum signatures, built in.** JWS, JWT and COSE sign and verify with `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (FIPS 204, RFC 9964), the lattice-based signatures NIST standardized to resist a quantum computer; `ML-DSA-87` is the signature parameter set NSA's CNSA 2.0 names. They run on the .NET `MLDsa` type with no extra package and no extra call, wherever the platform supports ML-DSA (OpenSSL 3.5 or later, or a recent Windows 11), and an `AKP` key's private material stays encrypted in memory like every other key's. JWE key management is classical: ML-KEM isn't implemented. [Sign with a post-quantum ML-DSA key](https://jose.ncode.io/guides/sign-and-verify-a-jws/#sign-with-a-post-quantum-ml-dsa-key).

Outside issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change.

## Installation

Before you depend on the packages, read the [support and compatibility policy](https://jose.ncode.io/reference/support-policy/): what a version number promises, which .NET releases the packages target, which versions get security fixes and how a public API is deprecated and removed.

Add the package to a project:

```shell
dotnet add package NCode.Jose
```

### Which packages to install

NCode.Jose is eighteen packages, with the NCode.Secrets packages that hold its keys, so an application installs only what its task needs. Most start with three: `NCode.Secrets`, the key model from [NCodeGroup/Secrets](https://github.com/NCodeGroup/Secrets), `NCode.Jose`, which signs and encrypts, and `NCode.Jwt`, which issues and validates JSON Web Tokens. Add an opt-in package when you need what it does:

| Package | What it is for |
|---|---|
| `NCode.Jose` | JWS signatures, post-quantum ML-DSA among them, JWE encryption, and DPoP proofs and their validation. |
| `NCode.Jose.EdDsa` | `Ed25519` and `Ed448` signatures, and `ECDH-ES` over X25519 and X448, with no third-party cryptography. |
| `NCode.Jose.Secp256k1` | `ES256K` signatures over secp256k1, where the platform's cryptography supports the curve. |
| `NCode.Jose.Discovery` | A provider's JWK Set and its OAuth 2.0 or OpenID Connect metadata, fetched over HTTPS, cached and refreshed, and status list tokens fetched over HTTP. |
| `NCode.Jose.DPoP.Http` | DPoP proofs on the requests an `HttpClient` sends. |
| `NCode.Jwt` | Issuing and validating JWTs under a policy you state, with the profiles of access tokens, ID tokens, client assertions, security event and logout tokens, request objects and authorization responses. |
| `NCode.Jwt.SdJwt` | Selective disclosure: issuing, presenting and verifying SD-JWTs and SD-JWT VCs. |
| `NCode.Jwt.AspNetCore` | The Bearer and DPoP authentication schemes and a JWK Set endpoint for ASP.NET Core, the only package that references ASP.NET Core. |
| `NCode.Cose` | COSE messages over CBOR: signed, MACed or encrypted. |
| `NCode.Cwt` | Issuing and validating CBOR Web Tokens. |

The `.Abstractions` packages, `NCode.Jwk`, `NCode.Jose.Json` and `NCode.Jose.Time` hold contracts and building blocks. The packages above bring them, so you install one yourself only to write code against its contracts or to use it on its own. [Choose your packages](https://jose.ncode.io/start/choose-your-packages/) matches each task to the packages it needs and shows how to register them.

## Quick start

Add the key model, the `NCode.Secrets` package from [NCodeGroup/Secrets](https://github.com/NCodeGroup/Secrets), and the JWT library too:

```shell
dotnet add package NCode.Secrets
dotnet add package NCode.Jwt
```

Register the libraries, create a key, issue a JWT and validate it under a stated policy: the algorithms it accepts, its key, its issuer, its audience and its lifetime.

<!-- snippet: QuickStart -->
```cs
var services = new ServiceCollection();
services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
await using var provider = services.BuildServiceProvider();

var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
var validator = provider.GetRequiredService<IJwtValidator>();

var keyBytes = RandomNumberGenerator.GetBytes(32);
var key = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
    throw new InvalidOperationException("HS256 is not registered.");

var now = TimeProvider.System.GetUtcNow();
var token = await jwtIssuer.IssueAsync(
    new JwtIssuanceParameters
    {
        SigningCredentials = new JoseSigningCredentials(key, hs256),
        Issuer = "https://issuer.example",
        Audiences = ["https://api.example"],
        IssuedAt = now,
        NotBefore = now,
        Expires = now.AddMinutes(5),
        SubjectClaims = [new Claim("sub", "alice")],
    },
    CancellationToken.None
);

var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
    .UseValidationKeys([key])
    .ValidateIssuer("https://issuer.example")
    .ValidateAudience("https://api.example")
    .ValidateTokenLifetime();
var result = await validator.ValidateAsync(token, parameters, CancellationToken.None);
```
<!-- endSnippet -->

## Usage

The [documentation site](https://jose.ncode.io/) has a guide for each task, and an [API reference](https://jose.ncode.io/reference/api/) of every public type.

### Sign and verify a JWS

[Sign and verify a JWS](https://jose.ncode.io/guides/sign-and-verify-a-jws/) with a post-quantum ML-DSA, HMAC, RSA or ECDSA key, with the payload in the token or detached from it.

### Encrypt and decrypt a JWE

[Encrypt and decrypt a JWE](https://jose.ncode.io/guides/encrypt-and-decrypt-a-jwe/) to an RSA or elliptic-curve key, a shared key or a password.

### Issue and validate a JWT

[Issue and validate a JWT](https://jose.ncode.io/guides/issue-and-validate-a-jwt/) under a policy you state, and add a requirement of your own.

### Issue and validate access tokens

[Issue and validate access tokens](https://jose.ncode.io/guides/issue-and-validate-access-tokens/): JWT access tokens (RFC 9068) and JWT introspection responses (RFC 9701), each with one builder and one validation call, and an access token's scopes.

### Validate ID tokens

[Validate ID tokens](https://jose.ncode.io/guides/validate-id-tokens/): an OpenID Connect ID token in one validation call, under OpenID Connect Core §3.1.3.7, with its `nonce`, `auth_time`, `acr`, `at_hash` and `c_hash` checks.

### Authenticate clients with JWT assertions

[Authenticate clients with JWT assertions](https://jose.ncode.io/guides/authenticate-clients-with-jwt-assertions/): a `private_key_jwt` or `client_secret_jwt` client assertion created with one builder and validated at the authorization server with one call, under RFC 7523 as RFC 10070 updates it, and used once through the replay requirement.

### Issue and validate security event tokens

[Issue and validate security event tokens](https://jose.ncode.io/guides/issue-and-validate-security-event-tokens/): a security event token (RFC 8417, with RFC 9493's `sub_id`) or an OpenID Connect back-channel logout token issued with one builder and validated with one call, its events read by their type.

### Secure authorization requests and responses

[Secure authorization requests and responses](https://jose.ncode.io/guides/secure-authorization-requests-and-responses/): a request object (RFC 9101) and a JWT-secured authorization response (JARM), signed and optionally encrypted, each created with one builder and validated with one call.

### Fetch a remote key set

[Fetch a remote key set](https://jose.ncode.io/guides/fetch-a-remote-key-set/): validate JWTs against the keys a provider publishes at its `jwks_uri`, fetched over HTTPS, cached and refreshed when a key rotates.

### Discover a provider

[Discover a provider](https://jose.ncode.io/guides/discover-a-provider/): read an OAuth 2.0 or OpenID Connect provider's metadata from its issuer, and validate JWTs against the keys of the `jwks_uri` it names.

### Send DPoP proofs

[Send DPoP proofs](https://jose.ncode.io/guides/send-dpop-proofs/) on the requests an `HttpClient` sends, bound to a DPoP access token, and answer a server's nonce challenge once.

### Validate DPoP proofs

[Validate DPoP proofs](https://jose.ncode.io/guides/validate-dpop-proofs/) on a server in one call: the proof, the server's nonce, the key the access token is bound to, and replay.

### Keys

[Keys, key types and remote keys](https://jose.ncode.io/guides/keys/): create and import keys, export a JWK, and hold keys in AWS KMS, Azure Key Vault or Google Cloud KMS.

### SD-JWT

[Selective disclosure](https://jose.ncode.io/guides/sd-jwt/): issue an SD-JWT, present some of its claims, and verify the presentation, also as an SD-JWT VC whose issuer key comes from its `x5c` certificate chain or its JWT VC Issuer Metadata.

### Token status lists

[Token status lists](https://jose.ncode.io/guides/token-status-lists/): publish the revocation and suspension status of tokens as a signed JWT or CWT status list token, and refuse a revoked or suspended JWT, SD-JWT or CWT through a resolver you supply.

### Authenticate bearer tokens

[Authenticate bearer tokens](https://jose.ncode.io/guides/authenticate-bearer-tokens/) in ASP.NET Core with `IJwtValidator` under a policy you state, and answer a failed token with `invalid_token` alone.

### Publish a JWK Set

[Publish a JWK Set](https://jose.ncode.io/guides/publish-a-jwk-set/) from an ASP.NET Core endpoint, so relying parties validate your tokens against the public halves of your keys.

### COSE and CWT

[COSE and CWT](https://jose.ncode.io/guides/cose-and-cwt/): sign and MAC CBOR messages, and issue and validate CBOR Web Tokens.

## How the packages fit together

Each library is a pair: an `.Abstractions` package of contracts, and an implementation that depends only on contracts, never on another implementation, so you can take, replace or build on one capability alone. `NCode.Jwk`, `NCode.Jose.Json` and `NCode.Jose.Time` are building blocks the other packages share, and opt-in packages keep their dependencies, such as ASP.NET Core, CBOR and an HTTP client, out of applications that don't use them. Each library registers on the builder of the library it needs, so a missing prerequisite is a compile error. [How the packages fit together](https://jose.ncode.io/concepts/how-the-packages-fit-together/) explains the split and the advanced uses it opens up, and [docs/architecture.md](docs/architecture.md) lists each component with the decisions behind it.

## Development

The quickest way to start is the dev container: open the repository in a GitHub Codespace, or in VS Code with the Dev Containers extension, and [.devcontainer/devcontainer.json](.devcontainer/devcontainer.json) installs PowerShell 7 and the project's tools and packages, so the commands below run as they are. [CONTRIBUTING.md](CONTRIBUTING.md) says what to install without it.

Run from the repository root in PowerShell 7.6 or later:

| Task | Command |
|---|---|
| Build | `dotnet build` |
| Test | `dotnet test` |

## AI-Assisted Workflow

This repository is set up for plan-then-execute coding: Claude Opus plans each change into `PLAN.md`, a cheaper model executes it one verified step at a time, and any step that needs a decision goes back to Opus. [AGENTS.md](AGENTS.md) is the index of the instructions every agent follows.

Work in Claude Code or GitHub Copilot, and switch whenever you like: both have the same commands, and `PLAN.md` is the only state they share, so one can plan and the other execute. Each bills its own subscription.

| Tool | Plan | Execute | Re-plan one step | Review | Land, then finish |
|---|---|---|---|---|---|
| Claude Code | `/plan-feature <what to build>` (or `/plan-bugfix`, `/plan-refactor`, `/plan-tests`, …), or `/plan-issue #42` for an issue, then review `PLAN.md` | `/orchestrate-plan` | `/replan-step N` | `/review-plan-diff` | `/ship-plan`, then `/finish-plan` |
| Copilot Chat in VS Code | The Copilot Planner agent on Opus, or `/plan-feature` or `/plan-issue #42` | Run all steps with subagents, or Execute next step | Re-plan with the planner | Review the work | `/ship-plan`, then `/finish-plan` |
| Copilot CLI | `copilot --model claude-opus-5.5`, then `/plan-feature` or `/plan-issue #42` | `/model claude-sonnet-5.5`, then `/orchestrate-plan` | `/replan-step N` | `/review-plan-diff` | `/ship-plan`, then `/finish-plan` |

In Claude Code, plan in Accept edits mode and execute in Auto. For the rare plan that needs the deepest thinking, `/plan-fable <request>` plans on Fable, and `/orchestrate-plan` executes it as it does any plan; `/replan-fable N` re-plans a step on Fable once Opus re-planned it twice without success.

Each plan gets its own git worktree under `.claude/worktrees/`, in every tool, so several sessions can work on different plans at once.

The workflow files come from a Copier template, which owns them: never edit `.template/`, `.template-version`, `.githooks/pre-push`, `.github/instructions/project-template.instructions.md`, `.copier-answers.yml`, `CLAUDE.md` or the commands, agents and skills the template generates. To change how agents work here, edit `AGENTS.md` or a file it lists. To pull in template improvements, run `.\.template\Update-Project.ps1`: it updates itself, replaces the template's files, merges template changes into the shared settings files, and never touches `AGENTS.md`, and in this README and the packages' readmes renders again only the blocks between `<!-- template:<name> -->` and `<!-- /template:<name> -->` markers, such as the header and the `## Project` list, from the answers: change them with `.\.template\Update-Project.ps1 -Data`, never by editing inside the markers. To plan the update first, with a trial run, the project files that need changing and the checks, run `/plan-template-update`. The weekly `template-update` workflow opens an issue, labeled `template-update`, when a newer template version is out, and closes it once the project has updated; `/plan-issue` plans it.

## Project

<!-- template:readme-project -->
- [Documentation site](https://jose.ncode.io/): the guides and the API reference.
- [Issues](https://github.com/NCodeGroup/Jose/issues): report a bug or ask for a feature.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to set up, build, test and propose a change.
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md) and [ROADMAP.md](ROADMAP.md): how we work together, who decides, and where the project is going.
- [docs/architecture.md](docs/architecture.md) and [docs/assurance-case.md](docs/assurance-case.md): how the project is built, and why it meets its security requirements.
- [docs/decisions/](docs/decisions/README.md): the decisions behind the design, the project's and the template's.
- [docs/replies.md](docs/replies.md): the replies the maintainers post to people outside the project.
- [CHANGELOG.md](CHANGELOG.md): in the Keep a Changelog format, what the product does until its first stable release, and what changed in each release from then on.
- [LICENSE.txt](LICENSE.txt): the license.
<!-- /template:readme-project -->

## License

NCode.Jose is licensed under the [Apache License 2.0](LICENSE.txt).
