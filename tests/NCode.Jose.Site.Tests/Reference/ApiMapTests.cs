// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Secrets.Collections;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jose.Secrets.RemoteKeys;
using NCode.Jwt.Validation;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The API map on /reference/api-map/: docs/site/_components/data/api-map.json lists every public type of every
/// package, with its kind and the summary of its XML documentation, as this test computes them from the packages'
/// assemblies (ADR-1570). With NCODE_JOSE_UPDATE_API_MAP set to 1, the test writes the file instead of comparing it.
/// Every project under src/ is a package the map lists and the page shows, so a new package can't be left out.
/// </summary>
public partial class ApiMapTests
{
    private const string MapPath = "docs/site/_components/data/api-map.json";
    private const string UpdateVariable = "NCODE_JOSE_UPDATE_API_MAP";
    private const string PagePath = "docs/site/reference/api-map.mdx";

    private static string[] Packages { get; } =
    [
        "NCode.Jose.Secrets.Abstractions",
        "NCode.Jose.Secrets",
        "NCode.Jose.Secrets.AwsKms",
        "NCode.Jose.Secrets.AzureKeyVault",
        "NCode.Jose.Secrets.GoogleCloudKms",
        "NCode.Jwk",
        "NCode.Jose.Abstractions",
        "NCode.Jose",
        "NCode.Jose.EdDsa",
        "NCode.Jose.Secp256k1",
        "NCode.Jwt.Abstractions",
        "NCode.Jwt",
        "NCode.Jwt.SdJwt",
        "NCode.Cose.Abstractions",
        "NCode.Cose",
        "NCode.Cwt.Abstractions",
        "NCode.Cwt",
        "NCode.Jose.Json",
        "NCode.Jose.Time",
    ];

    private static UTF8Encoding Utf8 { get; } =
        new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static JsonSerializerOptions JsonOptions { get; } =
        new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true,
            IndentSize = 2,
            NewLine = "\n",
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        };

    private static string Remedy =>
        $"set {UpdateVariable}=1, run this test again and commit the file it writes.";

    #region ApiMap Tests

    [Fact]
    public void ApiMap_WhenComparedWithThePackages_ListsEveryPublicType()
    {
        var root = FindRepositoryRoot();
        var path = Path.Combine(root, MapPath);
        var expected = CreateMap();

        if (Environment.GetEnvironmentVariable(UpdateVariable) == "1")
        {
            File.WriteAllText(path, expected, Utf8);
            return;
        }

        var exists = File.Exists(path);
        Assert.True(exists, $"{MapPath} does not exist: {Remedy}");
        var actual = File.ReadAllText(path, Utf8);
        var matches = string.Equals(expected, actual, StringComparison.Ordinal);
        Assert.True(
            matches,
            $"{MapPath} differs from the packages' public types: {Remedy}"
        );
    }

    [Fact]
    public void ApiMap_WhenASummaryHasAdjacentCodeSpans_KeepsThemApart()
    {
        // A summary's own backticks are written as apostrophes, so two backticks in a
        // row can only be two code spans with nothing between them, which the page runs
        // together.
        var map = CreateMap();

        Assert.DoesNotContain("``", map, StringComparison.Ordinal);
    }

    #endregion

    #region Packages Property Tests

    [Fact]
    public void Packages_WhenComparedWithSrc_ListEveryProject()
    {
        var root = FindRepositoryRoot();
        var source = Path.Combine(root, "src");
        List<string> projects = [];
        foreach (var folder in Directory.GetDirectories(source))
        {
            var name = Path.GetFileName(folder);
            var project = Path.Combine(folder, name + ".csproj");
            if (File.Exists(project))
                projects.Add(name);
        }

        projects.Sort(StringComparer.Ordinal);
        string[] packages = [.. Packages.Order(StringComparer.Ordinal)];
        Assert.Equal(packages, projects);
    }

    #endregion

    #region ApiMapPage Tests

    [Fact]
    public void ApiMapPage_WhenRead_ShowsEveryPackage()
    {
        var root = FindRepositoryRoot();
        var path = Path.Combine(root, PagePath);
        var page = File.ReadAllText(path, Utf8);

        foreach (var package in Packages)
        {
            var component = $"<ApiMap package=\"{package}\" />";
            Assert.Contains(component, page, StringComparison.Ordinal);
        }
    }

    #endregion

    #region GetKind Tests

    // Each expected value is read from the type's declaration under src/, so a wrong
    // kind fails here, which the map test, comparing the generator's output with a
    // file the generator wrote, can't catch.
    [Theory]
    [InlineData(typeof(AlgorithmType), "enum")]
    [InlineData(typeof(ISecretKeyCollection), "interface")]
    [InlineData(typeof(HashFunctionDelegate), "delegate")]
    [InlineData(typeof(KeyMetadata), "record struct")]
    [InlineData(typeof(JoseLibrary), "struct")]
    [InlineData(typeof(SecretKeyExtensions), "static class")]
    [InlineData(typeof(JoseCredentials), "abstract record")]
    [InlineData(typeof(RemoteSigningAlgorithm), "record")]
    [InlineData(typeof(AsymmetricSecretKey), "abstract class")]
    [InlineData(typeof(ExportedPublicKey), "class")]
    public void GetKind_WhenGivenAPackageType_ReturnsItsDeclaredKind(
        Type type,
        string expected
    )
    {
        var kind = GetKind(type);

        Assert.Equal(expected, kind);
    }

    #endregion

    #region FormatName Tests

    [Theory]
    [InlineData(typeof(ExportedPublicKey), "ExportedPublicKey")]
    [InlineData(typeof(JwtValidationHandler<>), "JwtValidationHandler<TRequirement>")]
    [InlineData(
        typeof(AlgorithmCodes.DigitalSignature),
        "AlgorithmCodes.DigitalSignature"
    )]
    public void FormatName_WhenGivenAPackageType_ReturnsItsCSharpName(
        Type type,
        string expected
    )
    {
        var name = FormatName(type);

        Assert.Equal(expected, name);
    }

    #endregion

    #region ToText Tests

    [Theory]
    [InlineData(
        "<summary>Reads a <see cref=\"T:NCode.Jwk.JsonWebKey\"/>.</summary>",
        "Reads a `JsonWebKey`."
    )]
    [InlineData(
        "<summary>See <see cref=\"M:NCode.Jwk.JsonWebKey.Parse(System.String)\"/>.</summary>",
        "See `Parse`."
    )]
    [InlineData(
        "<summary>A <seealso cref=\"T:System.Collections.Generic.List`1\"/>.</summary>",
        "A `List`."
    )]
    [InlineData(
        "<summary>Returns <see langword=\"null\"/>.</summary>",
        "Returns `null`."
    )]
    [InlineData(
        "<summary>Reads <paramref name=\"key\"/> and <typeparamref name=\"T\"/>.</summary>",
        "Reads `key` and `T`."
    )]
    [InlineData(
        "<summary>The <c>JWK</c> <c>crv</c> member.</summary>",
        "The `JWK` `crv` member."
    )]
    [InlineData(
        "<summary>Uses `ticks` and <c>a`b</c>.</summary>",
        "Uses 'ticks' and `a'b`."
    )]
    [InlineData("<summary><para>One</para><para>Two</para></summary>", "One Two")]
    [InlineData("<summary>  Spread\n   over   lines.  </summary>", "Spread over lines.")]
    public void ToText_WhenGivenASummary_RendersItsText(string xml, string expected)
    {
        var summary = XElement.Parse(xml, LoadOptions.PreserveWhitespace);

        var text = ToText(summary);

        Assert.Equal(expected, text);
    }

    #endregion

    // The test reads the committed files of the source tree, and in update mode writes
    // api-map.json there, so it walks up from the output folder to the folder that holds
    // NCode.Jose.slnx; copies in the output folder would be neither checked nor updated.
    private static string FindRepositoryRoot()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            var solution = Path.Combine(directory.FullName, "NCode.Jose.slnx");
            if (File.Exists(solution))
                return directory.FullName;
        }

        throw new InvalidOperationException(
            "No folder above the test holds NCode.Jose.slnx."
        );
    }

    private static string CreateMap()
    {
        var map = new ApiMapDocument(
            "The API map on /reference/api-map/, drawn by ApiMap.astro. ApiMapTests in "
                + "tests/NCode.Jose.Site.Tests writes it from the packages' public types and XML "
                + "documentation; never edit it by hand (ADR-1570).",
            [.. Packages.Select(CreatePackage)]
        );
        return JsonSerializer.Serialize(map, JsonOptions) + "\n";
    }

    private static ApiMapPackage CreatePackage(string packageName)
    {
        var assembly = Assembly.Load(new AssemblyName(packageName));
        var documentation = LoadDocumentation(assembly);
        var types = assembly
            .GetExportedTypes()
            .Where(type => !type.Name.Contains('<', StringComparison.Ordinal))
            .Where(type =>
                !type.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false)
            )
            .OrderBy(type => type.FullName, StringComparer.Ordinal)
            .Select(type => CreateType(type, documentation));
        var id = ToId(packageName);
        return new ApiMapPackage(id, packageName, [.. types]);
    }

    private static ApiMapType CreateType(
        Type type,
        Dictionary<string, string> documentation
    )
    {
        var fullName = type.FullName;
        Assert.NotNull(fullName);
        var docId = "T:" + fullName.Replace('+', '.');
        var summary = documentation.GetValueOrDefault(docId, string.Empty);
        var name = FormatName(type);
        var ns = type.Namespace ?? string.Empty;
        var id = ToId(ns + "." + name);
        var kind = GetKind(type);
        return new ApiMapType(id, name, ns, kind, summary);
    }

    private static string FormatName(Type type)
    {
        var prefix = type.DeclaringType is { } outer
            ? FormatName(outer) + "."
            : string.Empty;
        var name = type.Name;
        var tick = name.IndexOf('`', StringComparison.Ordinal);
        if (tick < 0)
            return prefix + name;

        var outerCount = type.DeclaringType?.GetGenericArguments().Length ?? 0;
        var parameters = type.GetGenericArguments().Skip(outerCount).Select(x => x.Name);
        return prefix + name[..tick] + "<" + string.Join(", ", parameters) + ">";
    }

    private static string GetKind(Type type)
    {
        if (type.IsEnum)
            return "enum";
        if (type.IsInterface)
            return "interface";
        if (typeof(Delegate).IsAssignableFrom(type))
            return "delegate";

        const BindingFlags instance = BindingFlags.Instance | BindingFlags.NonPublic;
        var isRecord =
            type.GetMethod("<Clone>$") is not null
            || (type.IsValueType && type.GetMethod("PrintMembers", instance) is not null);
        if (type.IsValueType)
            return isRecord ? "record struct" : "struct";
        if (type is { IsAbstract: true, IsSealed: true })
            return "static class";
        if (isRecord)
            return type.IsAbstract ? "abstract record" : "record";
        return type.IsAbstract ? "abstract class" : "class";
    }

    private static string ToId(string name)
    {
        var lowerCase = name.ToLowerInvariant();
        return IdPattern().Replace(lowerCase, "-").Trim('-');
    }

    private static Dictionary<string, string> LoadDocumentation(Assembly assembly)
    {
        var path = Path.ChangeExtension(assembly.Location, ".xml");
        var exists = File.Exists(path);
        Assert.True(exists, $"{path} does not exist: the package has no XML docs.");
        var text = File.ReadAllText(path, Utf8);
        // White space between two elements, as in <c>JWK</c> <c>crv</c>, keeps their
        // code spans apart.
        var document = XDocument.Parse(text, LoadOptions.PreserveWhitespace);
        var documentation = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var member in document.Descendants("member"))
        {
            var name = (string?)member.Attribute("name");
            var summary = member.Element("summary");
            if (
                name is not null
                && name.StartsWith("T:", StringComparison.Ordinal)
                && summary is not null
            )
                documentation[name] = ToText(summary);
        }

        return documentation;
    }

    private static string ToText(XElement summary)
    {
        var builder = new StringBuilder();
        AppendText(builder, summary);
        var text = builder.ToString();
        return WhitespacePattern().Replace(text, " ").Trim();
    }

    private static void AppendText(StringBuilder builder, XElement element)
    {
        foreach (var node in element.Nodes())
        {
            switch (node)
            {
                case XText text:
                    var plain = text.Value.Replace('`', '\'');
                    builder.Append(plain);
                    break;
                case XElement { Name.LocalName: "see" or "seealso" } see
                    when see.Attribute("cref") is { } cref:
                    var shortName = ShortName(cref.Value);
                    builder.Append('`').Append(shortName).Append('`');
                    break;
                case XElement { Name.LocalName: "see" } see
                    when see.Attribute("langword") is { } word:
                    builder.Append('`').Append(word.Value).Append('`');
                    break;
                case XElement { Name.LocalName: "paramref" or "typeparamref" } reference:
                    var referenceName = (string?)reference.Attribute("name");
                    builder.Append('`').Append(referenceName).Append('`');
                    break;
                case XElement { Name.LocalName: "c" } code:
                    var codeText = code.Value.Replace('`', '\'');
                    builder.Append('`').Append(codeText).Append('`');
                    break;
                case XElement child:
                    builder.Append(' ');
                    AppendText(builder, child);
                    builder.Append(' ');
                    break;
            }
        }
    }

    private static string ShortName(string cref)
    {
        var name = cref.Length > 2 && cref[1] == ':' ? cref[2..] : cref;
        var parenthesis = name.IndexOf('(', StringComparison.Ordinal);
        if (parenthesis >= 0)
            name = name[..parenthesis];
        var dot = name.LastIndexOf('.');
        if (dot >= 0)
            name = name[(dot + 1)..];
        var tick = name.IndexOf('`', StringComparison.Ordinal);
        return tick >= 0 ? name[..tick] : name;
    }

    [GeneratedRegex("[^a-z0-9]+")]
    private static partial Regex IdPattern();

    [GeneratedRegex(@"\s+")]
    private static partial Regex WhitespacePattern();

    private sealed record ApiMapDocument(
        [property: JsonPropertyName("$comment")] string Comment,
        IReadOnlyList<ApiMapPackage> Packages
    );

    private sealed record ApiMapPackage(
        string Id,
        string Name,
        IReadOnlyList<ApiMapType> Types
    );

    private sealed record ApiMapType(
        string Id,
        string Name,
        string Namespace,
        string Kind,
        string Summary
    );
}
