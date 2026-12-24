// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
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
using NCode.Jose.StatusLists;
using NCode.Jwt.Validation;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The API map on /reference/api-map/: docs/site/_components/data/api-map.json lists every public type of every
/// package, as one group per package and one entry per type, with its namespace, its declaration, the summary of its
/// XML documentation and the page that explains it, as this test computes them from the packages' assemblies
/// (ADR-1570, ADR-1591). The file takes the shape of the NCodeGroup/docs toolchain's schema, and the toolchain's
/// ApiMap component draws it. With NCODE_JOSE_UPDATE_API_MAP set to 1, the test writes the file instead of comparing
/// it. Every project under src/ is a package the map lists and the page shows, so a new package can't be left out.
/// </summary>
public partial class ApiMapTests
{
    private const string MapPath = "docs/site/_components/data/api-map.json";
    private const string UpdateVariable = "NCODE_JOSE_UPDATE_API_MAP";
    private const string PagePath = "docs/site/reference/api-map.mdx";
    private const string SchemaUrl =
        "https://raw.githubusercontent.com/NCodeGroup/docs/main/schema/api-map.schema.json";

    private const string KeysPage = "/guides/keys/";
    private const string JwsPage = "/guides/sign-and-verify-a-jws/";
    private const string JwtPage = "/guides/issue-and-validate-a-jwt/";
    private const string AccessTokensPage = "/guides/issue-and-validate-access-tokens/";
    private const string IdTokensPage = "/guides/validate-id-tokens/";
    private const string ClientAssertionsPage =
        "/guides/authenticate-clients-with-jwt-assertions/";
    private const string SecurityEventsPage =
        "/guides/issue-and-validate-security-event-tokens/";
    private const string SdJwtPage = "/guides/sd-jwt/";
    private const string AuthorizationPage =
        "/guides/secure-authorization-requests-and-responses/";
    private const string StatusListsPage = "/guides/token-status-lists/";
    private const string KeySetPage = "/guides/fetch-a-remote-key-set/";
    private const string ProviderPage = "/guides/discover-a-provider/";
    private const string DPoPPage = "/guides/send-dpop-proofs/";
    private const string ValidateDPoPPage = "/guides/validate-dpop-proofs/";
    private const string BearerPage = "/guides/authenticate-bearer-tokens/";
    private const string DPoPSchemePage = "/guides/authenticate-dpop-bound-tokens/";
    private const string JwksPage = "/guides/publish-a-jwk-set/";
    private const string CosePage = "/guides/cose-and-cwt/";
    private const string TelemetryPage = "/guides/collect-metrics-and-traces/";
    private const string ApiMapPage = "/reference/api-map/";

    // Each package with the page whose guide explains its types; the shared packages
    // have no guide of their own, so the map itself explains them.
    private static PackagePage[] Packages { get; } =
    [
        new("NCode.Jwk", KeysPage),
        new("NCode.Jose.Abstractions", JwsPage),
        new("NCode.Jose", JwsPage),
        new("NCode.Jose.EdDsa", JwsPage),
        new("NCode.Jose.Secp256k1", JwsPage),
        new("NCode.Jwt.Abstractions", JwtPage),
        new("NCode.Jwt", JwtPage),
        new("NCode.Jwt.SdJwt", SdJwtPage),
        new("NCode.Jose.Discovery.Abstractions", KeySetPage),
        new("NCode.Jose.Discovery", KeySetPage),
        new("NCode.Jose.DPoP.Http", DPoPPage),
        new("NCode.Jwt.AspNetCore", BearerPage),
        new("NCode.Cose.Abstractions", CosePage),
        new("NCode.Cose", CosePage),
        new("NCode.Cwt.Abstractions", CosePage),
        new("NCode.Cwt", CosePage),
        new("NCode.Jose.Json", ApiMapPage),
        new("NCode.Jose.Time", ApiMapPage),
    ];

    // Each type that a guide other than its package's explains, by its full name, with that guide's page.
    private static Dictionary<string, string> TypePages { get; } =
        new(StringComparer.Ordinal)
        {
            ["NCode.Cose.CoseTelemetry"] = TelemetryPage,
            ["NCode.Cwt.CwtTelemetry"] = TelemetryPage,
            ["NCode.Cwt.StatusLists.CwtStatusListTokenParameters"] = StatusListsPage,
            ["NCode.Cwt.StatusLists.ICwtStatusListTokenService"] = StatusListsPage,
            ["NCode.Cwt.Validation.CwtTokenStatusCheck"] = StatusListsPage,
            ["NCode.Jose.Certificates.X509AnchoredChain"] = CosePage,
            ["NCode.Jose.DPoP.DPoPNonceOptions"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.DPoPNonceValidationResult"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.DPoPProof"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.DPoPProofValidationParameters"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.DPoPProofValidationResult"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.DPoPRequestValidationParameters"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.DPoPRequestValidationResult"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.DPoPValidationFailureCodes"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.IDPoPNonceService"] = ValidateDPoPPage,
            ["NCode.Jose.DPoP.IDPoPRequestValidator"] = ValidateDPoPPage,
            ["NCode.Jose.Discovery.DiscoveryTelemetry"] = TelemetryPage,
            ["NCode.Jose.Discovery.IProviderMetadataSource"] = ProviderPage,
            ["NCode.Jose.Discovery.ProviderMetadata"] = ProviderPage,
            ["NCode.Jose.Discovery.ProviderMetadataKinds"] = ProviderPage,
            ["NCode.Jose.Discovery.ProviderMetadataSourceOptions"] = ProviderPage,
            ["NCode.Jose.Discovery.ProviderMetadataSourceRegistration"] = ProviderPage,
            ["NCode.Jose.Discovery.StatusListTokenResolverOptions"] = StatusListsPage,
            ["NCode.Jose.Discovery.StatusListTokenResolverRegistration"] =
                StatusListsPage,
            ["NCode.Jose.JoseTelemetry"] = TelemetryPage,
            ["NCode.Jose.Replay.IReplayCache"] = JwtPage,
            ["NCode.Jose.Replay.MemoryReplayCacheOptions"] = JwtPage,
            ["NCode.Jose.StatusLists.IStatusListTokenResolver"] = StatusListsPage,
            ["NCode.Jose.StatusLists.StatusListException"] = StatusListsPage,
            ["NCode.Jose.StatusLists.StatusListFailureCodes"] = StatusListsPage,
            ["NCode.Jose.StatusLists.StatusListMemberNames"] = StatusListsPage,
            ["NCode.Jose.StatusLists.StatusListReference"] = StatusListsPage,
            ["NCode.Jose.StatusLists.StatusListToken"] = StatusListsPage,
            ["NCode.Jose.StatusLists.TokenStatusList"] = StatusListsPage,
            ["NCode.Jose.StatusLists.TokenStatuses"] = StatusListsPage,
            ["NCode.Jwt.AspNetCore.DPoPAuthenticationDefaults"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.DPoPAuthenticationEvents"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.DPoPAuthenticationFailedContext"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.DPoPAuthenticationOptions"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.DPoPAuthenticationRegistration"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.DPoPChallengeContext"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.DPoPForbiddenContext"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.DPoPTokenValidatedContext"] = DPoPSchemePage,
            ["NCode.Jwt.AspNetCore.JsonWebKeySetEndpointOptions"] = JwksPage,
            ["NCode.Jwt.AspNetCore.JsonWebKeySetEndpointRouteBuilderExtensions"] =
                JwksPage,
            ["NCode.Jwt.Claims.JwtPayloadExtensions"] = AccessTokensPage,
            ["NCode.Jwt.JwtTelemetry"] = TelemetryPage,
            ["NCode.Jwt.Profiles.AccessTokenBuilder"] = AccessTokensPage,
            ["NCode.Jwt.Profiles.AccessTokenClaimExtensions"] = AccessTokensPage,
            ["NCode.Jwt.Profiles.AccessTokenProfileExtensions"] = AccessTokensPage,
            ["NCode.Jwt.Profiles.AuthorizationParameterClaimExtensions"] =
                AuthorizationPage,
            ["NCode.Jwt.Profiles.AuthorizationParameterNames"] = AuthorizationPage,
            ["NCode.Jwt.Profiles.AuthorizationResponseBuilder"] = AuthorizationPage,
            ["NCode.Jwt.Profiles.AuthorizationResponseProfileExtensions"] =
                AuthorizationPage,
            ["NCode.Jwt.Profiles.ClientAssertionBuilder"] = ClientAssertionsPage,
            ["NCode.Jwt.Profiles.ClientAssertionProfileExtensions"] =
                ClientAssertionsPage,
            ["NCode.Jwt.Profiles.ClientAssertionTypes"] = ClientAssertionsPage,
            ["NCode.Jwt.Profiles.ValidateClientAssertionOptions"] = ClientAssertionsPage,
            ["NCode.Jwt.Profiles.IdTokenBuilder"] = IdTokensPage,
            ["NCode.Jwt.Profiles.IdTokenProfileExtensions"] = IdTokensPage,
            ["NCode.Jwt.Profiles.UserInfoResponseBuilder"] = IdTokensPage,
            ["NCode.Jwt.Profiles.ValidateIdTokenOptions"] = IdTokensPage,
            ["NCode.Jwt.Profiles.IntrospectionResponseBuilder"] = AccessTokensPage,
            ["NCode.Jwt.Profiles.IntrospectionResponseProfileExtensions"] =
                AccessTokensPage,
            ["NCode.Jwt.Profiles.IJwtStatusListTokenReader"] = StatusListsPage,
            ["NCode.Jwt.Profiles.LogoutTokenBuilder"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.LogoutTokenClaimExtensions"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.LogoutTokenProfileExtensions"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.RequestObjectBuilder"] = AuthorizationPage,
            ["NCode.Jwt.Profiles.RequestObjectProfileExtensions"] = AuthorizationPage,
            ["NCode.Jwt.Profiles.SecurityEventTokenBuilder"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.SecurityEventTokenClaimExtensions"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.SecurityEventTokenProfileExtensions"] =
                SecurityEventsPage,
            ["NCode.Jwt.Profiles.SecurityEventTypes"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.ValidateLogoutTokenOptions"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.ValidateRequestObjectOptions"] = AuthorizationPage,
            ["NCode.Jwt.Profiles.ValidateSecurityEventTokenOptions"] = SecurityEventsPage,
            ["NCode.Jwt.Profiles.StatusListTokenBuilder"] = StatusListsPage,
            ["NCode.Jwt.Profiles.StatusListTokenProfileExtensions"] = StatusListsPage,
            ["NCode.Jwt.SdJwt.SdJwtTelemetry"] = TelemetryPage,
            ["NCode.Jwt.Validation.StatusListTokenRequirement"] = StatusListsPage,
            ["NCode.Jwt.Validation.TokenStatusRequirement"] = StatusListsPage,
            ["NCode.Jwt.Validation.X509ChainIssuer"] = SdJwtPage,
            ["NCode.Jwt.Validation.X509ChainIssuerRequirement"] = SdJwtPage,
        };

    private static Dictionary<Type, string> Keywords { get; } =
        new()
        {
            [typeof(void)] = "void",
            [typeof(bool)] = "bool",
            [typeof(byte)] = "byte",
            [typeof(sbyte)] = "sbyte",
            [typeof(char)] = "char",
            [typeof(short)] = "short",
            [typeof(ushort)] = "ushort",
            [typeof(int)] = "int",
            [typeof(uint)] = "uint",
            [typeof(long)] = "long",
            [typeof(ulong)] = "ulong",
            [typeof(float)] = "float",
            [typeof(double)] = "double",
            [typeof(decimal)] = "decimal",
            [typeof(string)] = "string",
            [typeof(object)] = "object",
        };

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
        var root = RepositoryRoot.Find();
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
        var root = RepositoryRoot.Find();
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
        string[] packages =
        [
            .. Packages.Select(package => package.Name).Order(StringComparer.Ordinal),
        ];
        Assert.Equal(packages, projects);
    }

    #endregion

    #region TypePages Property Tests

    [Fact]
    public void TypePages_WhenComparedWithThePackages_NameOnlyTheirPublicTypes()
    {
        var exported = new HashSet<string>(StringComparer.Ordinal);
        foreach (var package in Packages)
        {
            var assembly = Assembly.Load(new AssemblyName(package.Name));
            foreach (var type in assembly.GetExportedTypes())
            {
                if (type.FullName is { } fullName)
                    exported.Add(fullName);
            }
        }

        Assert.All(TypePages.Keys, name => Assert.Contains(name, exported));
    }

    #endregion

    #region ApiMapPage Tests

    [Fact]
    public void ApiMapPage_WhenRead_ShowsEveryPackage()
    {
        var root = RepositoryRoot.Find();
        var path = Path.Combine(root, PagePath);
        var page = File.ReadAllText(path, Utf8);

        foreach (var package in Packages)
        {
            var component = $"<ApiMap group=\"{ToId(package.Name)}\" />";
            Assert.Contains(component, page, StringComparison.Ordinal);
        }
    }

    #endregion

    #region GetKind Tests

    // Each expected value is read from the type's declaration, under src/ or, for a
    // key model type, in NCodeGroup/Secrets, so a wrong kind fails here, which the map
    // test, comparing the generator's output with a file the generator wrote, can't
    // catch.
    [Theory]
    [InlineData(typeof(AlgorithmType), "enum")]
    [InlineData(typeof(ISecretKeyCollection), "interface")]
    [InlineData(typeof(HashFunction), "delegate")]
    [InlineData(typeof(KeyMetadata), "record struct")]
    [InlineData(typeof(JoseLibrary), "struct")]
    [InlineData(typeof(SecretKeyExtensions), "static class")]
    [InlineData(typeof(JoseCredentials), "abstract record")]
    [InlineData(typeof(RemoteSigningAlgorithm), "sealed record")]
    [InlineData(typeof(JoseSigningCredentials), "sealed record")]
    [InlineData(typeof(AsymmetricSecretKey), "abstract class")]
    [InlineData(typeof(ExportedPublicKey), "sealed class")]
    [InlineData(typeof(JoseException), "class")]
    public void GetKind_WhenGivenAPackageType_ReturnsItsDeclaredKind(
        Type type,
        string expected
    )
    {
        var kind = GetKind(type);

        Assert.Equal(expected, kind);
    }

    #endregion

    #region GetDeclaration Tests

    [Theory]
    [InlineData(typeof(ExportedPublicKey), "public sealed class ExportedPublicKey")]
    [InlineData(
        typeof(JwtValidationHandler<>),
        "public abstract class JwtValidationHandler<TRequirement>"
    )]
    [InlineData(
        typeof(HashFunction),
        "public delegate bool HashFunction(ReadOnlySpan<byte> source, "
            + "Span<byte> destination, out int bytesWritten)"
    )]
    [InlineData(
        typeof(ResolveJwtValidationKeysAsync),
        "public delegate ValueTask<IReadOnlyCollection<SecretKey>> ResolveJwtValidationKeysAsync("
            + "JoseToken token, IPropertyBag propertyBag, "
            + "ISecretKeyCollectionProvider secretKeyCollectionProvider, "
            + "CancellationToken cancellationToken)"
    )]
    public void GetDeclaration_WhenGivenAPackageType_ReturnsItsCSharpDeclaration(
        Type type,
        string expected
    )
    {
        var declaration = GetDeclaration(type);

        Assert.Equal(expected, declaration);
    }

    #endregion

    #region GetSignatures Tests

    [Fact]
    public void GetSignatures_WhenTypeIsExperimental_PutsItsAttributeFirst()
    {
        var signatures = GetSignatures(typeof(TokenStatusList));

        Assert.Equal(
            [
                "namespace NCode.Jose.StatusLists;",
                "[Experimental(\"NCJEXP0002\")]",
                "public sealed class TokenStatusList",
            ],
            signatures
        );
    }

    #endregion

    #region FormatName Tests

    [Theory]
    [InlineData(typeof(ExportedPublicKey), "ExportedPublicKey")]
    [InlineData(typeof(JwtValidationHandler<>), "JwtValidationHandler<TRequirement>")]
    [InlineData(
        typeof(AlgorithmNames.DigitalSignature),
        "AlgorithmNames.DigitalSignature"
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

    // A bare URL is one word the page can't break, so a long one pushes its card past a
    // phone's width; the page breaks a link anywhere.
    [Theory]
    [InlineData(
        "<summary>Matches RFC 7515. https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.9</summary>",
        "Matches RFC 7515. [https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.9](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.9)"
    )]
    [InlineData(
        "<summary>See https://example.com/a.</summary>",
        "See [https://example.com/a](https://example.com/a)."
    )]
    public void ToText_WhenGivenABareUrl_WritesItAsALink(string xml, string expected)
    {
        var summary = XElement.Parse(xml, LoadOptions.PreserveWhitespace);

        var text = ToText(summary);

        Assert.Equal(expected, text);
    }

    #endregion

    private static string CreateMap()
    {
        var groups = Packages.Select(package => new ApiMapGroup(
            ToId(package.Name),
            package.Name
        ));
        var entries = Packages.SelectMany(CreateEntries);
        var map = new ApiMapDocument(
            SchemaUrl,
            "The API map on /reference/api-map/, drawn by the NCodeGroup/docs toolchain's "
                + "ApiMap component. ApiMapTests in tests/NCode.Jose.Site.Tests writes it from the "
                + "packages' public types and XML documentation; never edit it by hand "
                + "(ADR-1570, ADR-1591).",
            [.. groups],
            [.. entries]
        );
        return JsonSerializer.Serialize(map, JsonOptions) + "\n";
    }

    private static IEnumerable<ApiMapEntry> CreateEntries(PackagePage package)
    {
        var assembly = Assembly.Load(new AssemblyName(package.Name));
        var documentation = LoadDocumentation(assembly);
        var group = ToId(package.Name);
        return assembly
            .GetExportedTypes()
            .Where(type => !type.Name.Contains('<', StringComparison.Ordinal))
            .Where(type =>
                !type.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false)
            )
            .OrderBy(type => type.FullName, StringComparer.Ordinal)
            .Select(type => CreateEntry(type, documentation, group, package))
            .ToList();
    }

    private static ApiMapEntry CreateEntry(
        Type type,
        Dictionary<string, string> documentation,
        string group,
        PackagePage package
    )
    {
        var fullName = type.FullName;
        Assert.NotNull(fullName);
        var docId = "T:" + fullName.Replace('+', '.');
        var summary = documentation.GetValueOrDefault(docId, string.Empty);
        Assert.False(
            string.IsNullOrWhiteSpace(summary),
            $"{fullName} has no <summary>, which its API map entry needs."
        );
        var name = FormatName(type);
        var ns = type.Namespace ?? string.Empty;
        var id = ToId(ns + "." + name);
        var signatures = GetSignatures(type);
        return new ApiMapEntry(
            id,
            group,
            name,
            Member: null,
            signatures,
            summary,
            TypePages.GetValueOrDefault(fullName, package.Page),
            package.Name
        );
    }

    private static string FormatName(Type type)
    {
        var prefix = type.DeclaringType is { } outer
            ? FormatName(outer) + "."
            : string.Empty;
        return prefix + FormatOwnName(type);
    }

    private static string FormatOwnName(Type type)
    {
        var name = type.Name;
        var tick = name.IndexOf('`', StringComparison.Ordinal);
        if (tick < 0)
            return name;

        var outerCount = type.DeclaringType?.GetGenericArguments().Length ?? 0;
        var parameters = type.GetGenericArguments().Skip(outerCount).Select(x => x.Name);
        return name[..tick] + "<" + string.Join(", ", parameters) + ">";
    }

    /// <summary>
    /// Gets the lines of code the map shows for a type: its namespace, the attribute that
    /// marks it experimental when it is one (ADR-1689 decision 3) and its declaration.
    /// </summary>
    private static string[] GetSignatures(Type type)
    {
        var ns = $"namespace {type.Namespace};";
        var declaration = GetDeclaration(type);
        var experimental = type.GetCustomAttribute<ExperimentalAttribute>(inherit: false);
        return experimental is null
            ? [ns, declaration]
            : [ns, $"[Experimental(\"{experimental.DiagnosticId}\")]", declaration];
    }

    // The type's declaration as C# writes it, without its base types: a delegate with
    // its return type and parameters, and any other type with its kind and name.
    private static string GetDeclaration(Type type)
    {
        var kind = GetKind(type);
        var name = FormatOwnName(type);
        if (kind != "delegate")
            return $"public {kind} {name}";

        var invoke = type.GetMethod("Invoke");
        Assert.NotNull(invoke);
        var returnType = FormatTypeReference(invoke.ReturnType);
        var parameters = invoke.GetParameters().Select(FormatParameter);
        return $"public delegate {returnType} {name}({string.Join(", ", parameters)})";
    }

    private static string FormatParameter(ParameterInfo parameter)
    {
        var type = parameter.ParameterType;
        var modifier = string.Empty;
        if (type.IsByRef)
        {
            modifier =
                parameter.IsOut ? "out "
                : parameter.IsIn ? "in "
                : "ref ";
            type = type.GetElementType() ?? type;
        }

        return modifier + FormatTypeReference(type) + " " + parameter.Name;
    }

    private static string FormatTypeReference(Type type)
    {
        if (Keywords.TryGetValue(type, out var keyword))
            return keyword;
        if (Nullable.GetUnderlyingType(type) is { } underlying)
            return FormatTypeReference(underlying) + "?";
        if (type.IsArray && type.GetElementType() is { } element)
            return FormatTypeReference(element) + "[]";
        if (type.IsGenericParameter || !type.IsGenericType)
            return type.Name;

        var name = type.Name;
        var tick = name.IndexOf('`', StringComparison.Ordinal);
        var arguments = type.GetGenericArguments().Select(FormatTypeReference);
        return name[..tick] + "<" + string.Join(", ", arguments) + ">";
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
        var modifier =
            type.IsAbstract ? "abstract "
            : type.IsSealed ? "sealed "
            : string.Empty;
        return modifier + (isRecord ? "record" : "class");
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

    /// <summary>
    /// Appends the text of an XML documentation element as the map's text: a reference or
    /// <c>c</c> element as a code span, and a bare URL as a link, which the page can break
    /// anywhere.
    /// </summary>
    private static void AppendText(StringBuilder builder, XElement element)
    {
        foreach (var node in element.Nodes())
        {
            switch (node)
            {
                case XText text:
                    var plain = text.Value.Replace('`', '\'');
                    var linked = UrlPattern().Replace(plain, "[$0]($0)");
                    builder.Append(linked);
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

    /// <summary>
    /// Matches a bare http or https URL in a summary's text, without the punctuation mark
    /// that ends its sentence.
    /// </summary>
    [GeneratedRegex(@"https?://[^\s()<>\[\]]*[^\s()<>\[\].,;:!?]")]
    private static partial Regex UrlPattern();

    private sealed record PackagePage(string Name, string Page);

    private sealed record ApiMapDocument(
        [property: JsonPropertyName("$schema")] string Schema,
        [property: JsonPropertyName("$comment")] string Comment,
        IReadOnlyList<ApiMapGroup> Groups,
        IReadOnlyList<ApiMapEntry> Entries
    );

    private sealed record ApiMapGroup(string Id, string Title);

    private sealed record ApiMapEntry(
        string Id,
        string Group,
        string Type,
        string? Member,
        IReadOnlyList<string> Signatures,
        string Summary,
        string Page,
        string Package
    );
}
