// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// An example RFC 9901 publishes, read from its data file in the <c>SpecificationExamples</c> folder, which the build
/// copies beside the test assembly: the claims its issuer starts from, the payload and disclosures it issues, and the
/// SD-JWT and presentation it gives, as published, without the line breaks the specification adds for display.
/// </summary>
internal sealed class SpecificationExample
{
    /// <summary>
    /// The name of the data file member that holds the claims the example's issuer starts from.
    /// </summary>
    private const string ClaimsMemberName = "claims";

    /// <summary>
    /// The name of the data file member that holds the example's disclosures.
    /// </summary>
    private const string DisclosuresMemberName = "disclosures";

    /// <summary>
    /// The name of the data file member that holds the payload of the presentation's Key Binding JWT.
    /// </summary>
    private const string KeyBindingMemberName = "keyBinding";

    /// <summary>
    /// Gets the folder beside the test assembly that holds the data files and their readme.
    /// </summary>
    public static string FolderPath { get; } =
        Path.Combine(AppContext.BaseDirectory, "SpecificationExamples");

    /// <summary>
    /// Lists the names of the data files in <see cref="FolderPath"/>, in ordinal order.
    /// </summary>
    public static IReadOnlyList<string> ListFileNames() =>
        [
            .. Directory
                .EnumerateFiles(FolderPath, "*.json")
                .Select(path => Path.GetFileName(path))
                .Order(StringComparer.Ordinal),
        ];

    /// <summary>
    /// Reads the data file with the given name from <see cref="FolderPath"/>.
    /// </summary>
    public static SpecificationExample Load(string fileName)
    {
        var json = File.ReadAllText(Path.Combine(FolderPath, fileName), SecureEncoding.UTF8);
        return Parse(fileName, json);
    }

    /// <summary>
    /// Reads an example from the JSON a data file with the given name would hold.
    /// </summary>
    public static SpecificationExample Parse(string fileName, string json) =>
        new(fileName, JsonElement.Parse(json));

    /// <summary>
    /// Imports the public key a JWK holds into the key model through the JSON Web Key projection of its key type, from
    /// the services of the JOSE library.
    /// </summary>
    public static SecretKey CreatePublicKey(IServiceProvider serviceProvider, JsonElement jwk)
    {
        var projectionCatalog = serviceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypeCatalog = serviceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var keyType = jwk.GetProperty(JsonWebKeyParameterNames.KeyType).GetString() ?? "";
        if (
            !projectionCatalog.TryGetByJwkKeyType(keyType, out var projection)
            || !keyTypeCatalog.TryGet(projection.KeyType, out var descriptor)
        )
            throw new NotSupportedException($"The key type '{keyType}' is not supported.");

        return descriptor.ImportPublicKey(new KeyMetadata(), projection.ReadPublicKey(jwk));
    }

    /// <summary>
    /// Initializes an example from the name of its data file and the JSON object the file holds.
    /// </summary>
    private SpecificationExample(string fileName, JsonElement root)
    {
        FileName = fileName;
        Root = root;
    }

    /// <summary>
    /// Gets the name of the example's data file, such as <c>rfc9901-section-5.json</c>.
    /// </summary>
    public string FileName { get; }

    /// <summary>
    /// Gets the JSON object the data file holds.
    /// </summary>
    public JsonElement Root { get; }

    /// <summary>
    /// Gets the example's keys, as the JWKs the specification publishes, in the order the data file lists them; an
    /// entry that is a string names the data file whose keys the example uses. They are read on the first access and
    /// kept, so a data file an entry names is read once.
    /// </summary>
    public IReadOnlyList<JsonElement> Keys =>
        field ??= [
            .. Root.GetProperty("keys")
                .EnumerateArray()
                .SelectMany(key =>
                    key.ValueKind == JsonValueKind.String ? Load(key.GetString() ?? "").Keys : [key]
                ),
        ];

    /// <summary>
    /// Gets the JWT Claims Set the example's issuer starts from, or <see langword="null"/> when the example publishes
    /// no issuance.
    /// </summary>
    public JsonElement? Claims =>
        Root.TryGetProperty(ClaimsMemberName, out var claims) ? claims : null;

    /// <summary>
    /// Gets the JSON Pointers of the claims the example's text makes selectively disclosable, in the order the issuer
    /// reaches them.
    /// </summary>
    public IReadOnlyList<string> DisclosablePaths =>
        [
            .. Root.GetProperty("disclosablePaths")
                .EnumerateArray()
                .Select(path => path.GetString() ?? ""),
        ];

    /// <summary>
    /// Gets the payload of the example's issuer-signed JWT.
    /// </summary>
    public JsonElement Payload => Root.GetProperty("payload");

    /// <summary>
    /// Gets the example's disclosures, in the order the specification lists them; empty when it lists none. They are
    /// read on the first access and kept.
    /// </summary>
    public IReadOnlyList<SpecificationDisclosure> Disclosures =>
        field ??= Root.TryGetProperty(DisclosuresMemberName, out var disclosures)
            ? [.. disclosures.EnumerateArray().Select(entry => new SpecificationDisclosure(entry))]
            : [];

    /// <summary>
    /// Gets the SD-JWT the example's issuer gives, with every disclosure, or <see langword="null"/> when the example
    /// publishes none.
    /// </summary>
    public string? SdJwt => GetString("sdJwt");

    /// <summary>
    /// Gets the presentation the example's holder sends, or <see langword="null"/> when the example publishes none.
    /// </summary>
    public string? Presentation => GetString("presentation");

    /// <summary>
    /// Gets the payload of the presentation's Key Binding JWT, or <see langword="null"/> when the presentation carries
    /// none.
    /// </summary>
    public JsonElement? KeyBinding =>
        Root.TryGetProperty(KeyBindingMemberName, out var keyBinding) ? keyBinding : null;

    /// <summary>
    /// Gets the claims the specification says a verifier has once it has verified the presentation.
    /// </summary>
    public JsonElement ProcessedPayload => Root.GetProperty("processedPayload");

    /// <summary>
    /// Gets the value of the named string member of the data file, or <see langword="null"/> when it has none.
    /// </summary>
    private string? GetString(string name) =>
        Root.TryGetProperty(name, out var value) ? value.GetString() : null;
}
