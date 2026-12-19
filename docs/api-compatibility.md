# Public API compatibility

This page holds the rules contributors follow to keep the packages compatible. What a version promises to the
applications that use the packages, which .NET releases they target, which versions get security fixes and how a
public API is deprecated and removed are in the
[support and compatibility policy](https://jose.ncode.io/reference/support-policy/) on the documentation site.

After its first stable release, the public API of a published package evolves additively. The rules are in
[ADR-0131](decisions/project-template/0131-public-api-is-tracked-and-evolves-compatibly.md),
[ADR-0136](decisions/project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md),
[ADR-0147](decisions/project-template/0147-packages-are-validated-against-the-last-published-package.md),
and [ADR-0150](decisions/project-template/0150-a-workflow-raises-the-package-validation-baseline-after-each-release.md):

- Add a new overload instead of changing a signature.
- Take required inputs as constructor parameters and optional ones as `init` properties.
- Deprecate with `[Obsolete]`, then remove in the next major version.
- Nullability is part of the signature: changing `string` to `string?` or back is a change to the API.

## What checks it

1. The PublicAPI analyzer, on every build: `RS0016` for a public symbol that is not listed and `RS0017` for a listed symbol that is gone, against `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt`.
2. Package validation (`CP` diagnostics), on every `dotnet pack`: the full `./build/dod.ps1`, CI and `publish.yml`, but not `./build/dod.ps1 -Fast`. It compares each target framework with the others and, once the project sets a baseline, the package with the last published one.

## Changing the public API

Run `./build/Update-PublicApi.ps1` and review the `PublicAPI.Unshipped.txt` diff. A removal is a `*REMOVED*` line, allowed only in a new major version. Raise `version` in `version.json`: the next minor for an addition, the next major for a break.

## Experimental APIs

Each public type and member that implements an Internet-Draft carries `ExperimentalAttribute`, `NCJEXP0001` for SD-JWT VC and `NCJEXP0002` for the Token Status List, and stays outside the rules above: a minor release may change or remove it ([ADR-1689](decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md) decision 3).

- A new API of a draft carries its draft's attribute from the start, on its type when the whole type follows the draft. The repository's own projects suppress both IDs in `Directory.Build.props`, so `ExperimentalApisTests` in `tests/NCode.Jose.Site.Tests` checks the attributes: it lists each package's experimental APIs and fails on a public member that names an experimental type without the attribute.
- The PublicAPI analyzer writes an experimental entry with its ID in front, such as `[NCJEXP0002]NCode.Jose.StatusLists.TokenStatusList`. Adding or removing the attribute on a shipped API replaces its entries: `./build/Update-PublicApi.ps1` adds the new entries and the `*REMOVED*` line of each shipped one they replace.
- After 1.0.0, adding the attribute to a stable API breaks its callers, so it waits for a major version. The change that takes a draft's RFC removes that draft's attribute ([ADR-1648](decisions/1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md) decision 5).

## Releasing and the baseline

The release change sets `version.json`, and from 1.0.0 on it also runs `./build/Update-PublicApi.ps1 -Release`, which moves the `PublicAPI.Unshipped.txt` entries into `PublicAPI.Shipped.txt`: before 1.0, the whole surface may stay in `PublicAPI.Unshipped.txt`, and the change that prepares a release candidate of 1.0.0 moves it too, so `PublicAPI.Unshipped.txt` then shows what changes after the candidate, as [A release candidate](#a-release-candidate) says. The project sets `<PackageValidationBaselineVersion>` once, to the last version on nuget.org, in `Directory.Build.props` after the import or in the packable project's `.csproj`; `.\.template\Update-Project.ps1` and the template's `Adopt-Project.ps1` name that version. From then on `./build/Update-Baseline.ps1 -Version <version>` raises it once nuget.org lists a release, and on GitHub `.github/workflows/raise-baseline.yml` runs it after each release, pushes its branch and opens an issue whose link opens the pull request to merge. A baseline one release behind still compares against a real release and only misses the breaks since then, so a late raise is safe too. A pre-release project, whose `AGENTS.md` Landing section says `pre-release: untracked` and that has no version tag of 1.0.0 or later, sets no baseline before its first stable release reaches nuget.org, and the scripts name none until then ([ADR-0157](decisions/project-template/0157-a-pre-release-library-sets-no-package-validation-baseline.md)).

A local pack proves the comparison only when package validation runs in it. The SDK's `RunPackageValidation` target, which runs after `Pack`, is incremental: a pack skips it when the `Microsoft.NET.ApiCompat.ValidatePackage.semaphore` file that the target writes in the project's `obj/` folder once it has validated is newer than each of its inputs, the pack's inputs, which include the project's MSBuild files, such as `Directory.Build.props`, and the suppression files. The baseline version is no input of its own: raising it in `Directory.Build.props`, as `./build/Update-Baseline.ps1` does, makes that file newer, so the next pack compares again, but a pack whose baseline changed without a file changing, such as with `-p:PackageValidationBaselineVersion=<version>` on the command line, skips the comparison in a checkout that a pack has validated before, unless another input changed since. Before a pack there that must prove the comparison, delete each semaphore file under `src/`, such as with `Get-ChildItem src -Recurse -Filter Microsoft.NET.ApiCompat.ValidatePackage.semaphore | Remove-Item`; a CI run packs in a new checkout, which has no `obj/` folder. The restore downloads the baseline package as a `PackageDownload` of exactly that version, and right after nuget.org publishes the version, it can fail with `NU1102`, `Unable to find package <id> with version (= <version>)`, while NuGet's HTTP cache, whose entries typically expire after 30 minutes, still holds the package's version list from before the publication: run `dotnet restore --no-http-cache` first.

## A release candidate

Before a major version's first release, its release candidates, `<major>.0.0-rc.<n>` with `n` from 1, such as `1.0.0-rc.1`, go to nuget.org as prereleases, published by hand, because `.template/Publish-Release.ps1` releases no version with a prerelease label ([ADR-1696](decisions/1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md)).

1. The change that prepares one sets `version` in `version.json` to the candidate's version and runs `./build/Update-PublicApi.ps1 -Release`. Its pull request has no `Release:` line, so its merge tags and publishes nothing.
2. Once it merges and every Actions run on its merge commit has passed, a maintainer publishes it from a clone of the repository, in PowerShell 7 at its root, with `$sha` set to the pull request's merge commit and `$tag` to `v` and the candidate's version. The tag push and the release can't be undone.

```powershell
$sha = '<the merge commit>'; $tag = 'v1.0.0-rc.1'
git fetch origin --tags
git merge-base --is-ancestor $sha origin/main; if ($LASTEXITCODE) { throw "$sha isn't on main." }
if ((git show "${sha}:version.json" | ConvertFrom-Json).version -cne $tag.Substring(1)) { throw "version.json at $sha doesn't hold $($tag.Substring(1))." }
$notes = Join-Path ([IO.Path]::GetTempPath()) "release-notes-$tag.md"
./.template/Publish-Release.ps1 -Notes ($tag -replace '-.*$') -Commit $sha -OutFile $notes
git tag -a $tag -m $tag $sha
git push origin "refs/tags/$tag"
if ((Get-Content -Raw -LiteralPath $notes).Length -lt 125000) {
    gh release create $tag --verify-tag --prerelease --latest=false --title $tag --notes-file $notes
} else {
    gh release create $tag --verify-tag --prerelease --latest=false --title $tag --notes "The notes are attached as release-notes-$tag.md." $notes
}
```

3. The release's publication starts `.github/workflows/publish.yml`, which packs every package at the tag's version, pushes them to nuget.org, attaches them and their provenance to the release and, for a version with a label, raises no package validation baseline. Check that its run passed and that nuget.org lists every package at the candidate's version.

A candidate's tag can't be moved or deleted, and nuget.org never takes a version twice, so a candidate with a fault is followed by the next one, never replaced. The changelog gets no section for a candidate, and `.template/Publish-Release.ps1` and `.template/Get-PlanState.ps1` count no labelled tag as a version tag, so the project stays pre-release until 1.0.0, and a later plan with a `Release:` line sets `version.json` to its unlabelled version.

## An intended break

`dotnet pack <project> -p:ApiCompatGenerateSuppressionFile=true` writes `CompatibilitySuppressions.xml`. Review it like the API diff. When `./build/Update-Baseline.ps1` raises the baseline to the first release of the new major version, it removes the baseline suppressions, the entries with `<IsBaselineSuppression>true</IsBaselineSuppression>` and the `PKV006` and `PKV007` entries for a dropped target framework, which then match nothing and which package validation rejects as unnecessary. It keeps any suppression between the package's own target frameworks and deletes the file when nothing is left. Remove them the same way when you raise the baseline by hand. `./build/Update-Baseline.ps1 -RegenerateSuppressions` then packs each such project once with `ApiCompatGenerateSuppressionFile=true`, so the suppressions the default branch's changes since that release need are written again and the raise still packs; `.github/workflows/raise-baseline.yml` passes it.

## Known limit

The pack may print "Could not resolve reference '<assembly>.dll'" for a transitive dependency. It doesn't fail the pack.

Package validation gives each target framework's compile references to ApiCompat, never the runtime-only assemblies. A dependency package that ships a placeholder (`lib/<tfm>/_._`) as its compile asset and its real assembly only at run time, such as `Microsoft.VisualStudio.Threading.Only`, which `Nerdbank.Streams` brings in, is therefore unresolved, once per target framework. Your own code compiled without that assembly, so none of its types can be in your public API (using one is CS0012), and the warning hides no change to your API. Nothing needs fixing.

To silence it anyway, add this to `Directory.Build.props` after the import, with the assembly's path as the package's `lib` file under `$(NuGetPackageRoot)`. The package version in the path is the one this example's restore resolved, and `netN.0` stands for the target framework; use the ones your own restore resolved, which `obj/project.assets.json` lists, or the target has no effect and the warning stays. The target hooks the SDK's private `_GetReferencePathFromInnerProjects` target, so check it after an SDK update:

```xml
<Target Name="ResolveRuntimeOnlyReferences" BeforeTargets="RunPackageValidation" DependsOnTargets="_GetReferencePathFromInnerProjects">
  <PropertyGroup>
    <_RuntimeOnlyReference>$(NuGetPackageRoot)microsoft.visualstudio.threading.only/17.13.61/lib/netN.0/Microsoft.VisualStudio.Threading.dll</_RuntimeOnlyReference>
  </PropertyGroup>
  <ItemGroup>
    <PackageValidationReferencePath Update="@(PackageValidationReferencePath)" ReferencePath="%(PackageValidationReferencePath.ReferencePath),$(_RuntimeOnlyReference)" />
  </ItemGroup>
</Target>
```

## Hand-editing PublicAPI files

Prefer the IDE's code fix. The cases that are not obvious:

- Interface variance is not written: list `IFoo<TJob>`, never `IFoo<in TJob>`, or both `RS0016` and `RS0017` fire.
- A non-positional `record class` lists the type and each `.Prop.get` and `.Prop.init`, but no `Type.Type() -> void` constructor line (`RS0017` if present).
- A non-positional `readonly record struct` does list `Type.Type() -> void` plus its properties.
- Compiler-synthesized record members (`Equals`, `GetHashCode`, `ToString`, `Deconstruct`, `PrintMembers`, `with`, operators) are never listed.
- An `extension(Receiver)` block needs the class and the block marker `Ns.Class.extension(Receiver!)`, then two lines for each member: the member line, such as `Ns.Class.extension(Receiver!).Member<T>() -> ReturnType!`, and its static form, such as `static Ns.Class.Member<T>(this Receiver! receiver) -> ReturnType!`. `./build/Update-PublicApi.ps1` writes both.
- An experimental API's entry starts with its diagnostic ID in brackets, `[<ID>]`, on every member the `ExperimentalAttribute` covers, a type's members included; [Experimental APIs](#experimental-apis) says what changes in the entries when the attribute is added or removed.

The fastest path: write the best guess, build, and let `RS0016` and `RS0017` dictate the text.
