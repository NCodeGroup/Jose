// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.EdDsa.KeyTypes;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.EdDsa.Tests.SpecificationExamples;

/// <summary>
/// An example RFC 8037 publishes, read from its data file in the <c>SpecificationExamples</c> folder, which the build
/// copies beside the test assembly: a copy of the members of the core tests' <c>SpecificationExample</c> that these
/// tests call, which creates <c>OKP</c> keys where that one creates <c>oct</c>, <c>RSA</c> and <c>EC</c> keys, and
/// which reads the members of a key agreement example.
/// </summary>
// The other copy of this class is tests/NCode.Jose.Tests/SpecificationExamples/SpecificationExample.cs. A change to
// what a member both copies hold does is made to both.
internal sealed class SpecificationExample
{
    /// <summary>
    /// The name of the data file member that holds a key agreement example's shared secret.
    /// </summary>
    private const string SharedSecretMemberName = "sharedSecret";

    /// <summary>
    /// Gets the folder beside the test assembly that holds the data files and their readme.
    /// </summary>
    public static string FolderPath { get; } =
        Path.Combine(AppContext.BaseDirectory, "SpecificationExamples");

    /// <summary>
    /// Gets the forms a serialization takes in a data file, <c>compact</c>, <c>flattened</c> and <c>general</c>, in that
    /// order.
    /// </summary>
    public static IReadOnlyList<string> Forms { get; } = ["compact", "flattened", "general"];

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
    /// Creates the secret key an <c>OKP</c> JWK holds, under the JWK's <c>kid</c> when it has one: from its <c>d</c>
    /// when it has one, which derives its public key, and from its public members otherwise.
    /// </summary>
    public static SecretKey CreateKey(
        ISecretKeyTypeDescriptor descriptor,
        IJsonWebKeyProjection projection,
        JsonElement jwk
    )
    {
        var keyType = GetMember(jwk, JsonWebKeyParameterNames.KeyType);
        if (keyType != JsonWebKeyTypes.Okp)
            throw new NotSupportedException($"The key type '{keyType}' is not supported.");

        var metadata = new KeyMetadata { KeyId = GetMember(jwk, JsonWebKeyParameterNames.KeyId) };
        if (GetMember(jwk, JsonWebKeyParameterNames.D) is not { } privateKey)
            return descriptor.ImportPublicKey(metadata, projection.ReadPublicKey(jwk));

        return CreatePrivateKey(
            descriptor,
            metadata,
            GetMember(jwk, JsonWebKeyParameterNames.Curve),
            BinaryTextEncoding.DecodeToArray(privateKey, BinaryTextFormat.Base64UrlStrict)
        );
    }

    /// <summary>
    /// Creates the <c>OKP</c> secret key of a raw private key on the named curve, which derives its public key.
    /// </summary>
    public static SecretKey CreatePrivateKey(
        ISecretKeyTypeDescriptor descriptor,
        KeyMetadata metadata,
        string? curveName,
        ReadOnlySpan<byte> privateKey
    )
    {
        if (!OkpCurves.TryGetByName(curveName, out var curve))
            throw new NotSupportedException($"The curve '{curveName}' is not supported.");

        var pkcs8 = BufferFactory.CreateArrayBufferWriter();
        OkpKeyEncoder.WritePkcs8(curve, privateKey, ref pkcs8);
        return descriptor.DeserializeKeyMaterial(
            metadata,
            SecretEncodings.Pkcs8,
            pkcs8.WrittenSpan
        );
    }

    /// <summary>
    /// Gets the value of a JWK's string member, or <see langword="null"/> when it has none.
    /// </summary>
    internal static string? GetMember(JsonElement jwk, string name) =>
        jwk.TryGetProperty(name, out var value) ? value.GetString() : null;

    /// <summary>
    /// Initializes an example from the name of its data file and the JSON object the file holds.
    /// </summary>
    private SpecificationExample(string fileName, JsonElement root)
    {
        FileName = fileName;
        Root = root;
    }

    /// <summary>
    /// Gets the name of the example's data file, such as <c>rfc8037-appendix-a.1.json</c>.
    /// </summary>
    public string FileName { get; }

    /// <summary>
    /// Gets the JSON object the data file holds.
    /// </summary>
    public JsonElement Root { get; }

    /// <summary>
    /// Gets the example's payload, decoded from the base64url form the data file holds.
    /// </summary>
    public byte[] Payload => GetBytes("payload");

    /// <summary>
    /// Gets a value indicating whether the example gives a serialization in none of the <see cref="Forms"/>, so it
    /// publishes its keys alone.
    /// </summary>
    public bool IsKeyExample => !Forms.Any(form => Root.TryGetProperty(form, out _));

    /// <summary>
    /// Gets the JWK SHA-256 Thumbprint the specification publishes for the example's key, or <see langword="null"/>
    /// when it publishes none.
    /// </summary>
    public string? Thumbprint =>
        Root.TryGetProperty("thumbprint", out var thumbprint) ? thumbprint.GetString() : null;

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
    /// Gets a value indicating whether the example is a key agreement, one whose data file gives the shared secret its
    /// two parties compute.
    /// </summary>
    public bool IsKeyAgreement => Root.TryGetProperty(SharedSecretMemberName, out _);

    /// <summary>
    /// Gets the private key the sender of a key agreement example draws for its ephemeral key, decoded from the
    /// base64url form the data file holds.
    /// </summary>
    public byte[] EphemeralSecret => GetBytes("ephemeralSecret");

    /// <summary>
    /// Gets the JWE Protected Header the specification gives for a key agreement example, whose <c>epk</c> is the
    /// sender's ephemeral public key.
    /// </summary>
    public JsonElement Header => Root.GetProperty("header");

    /// <summary>
    /// Gets the shared secret <c>Z</c> both parties of a key agreement example compute, decoded from the base64url form
    /// the data file holds.
    /// </summary>
    public byte[] SharedSecret => GetBytes(SharedSecretMemberName);

    /// <summary>
    /// Gets the example's serialization in the given form, <c>compact</c>, <c>flattened</c> or <c>general</c>, as the
    /// token text a serializer reads, or <see langword="null"/> when the specification gives none in that form.
    /// </summary>
    public string? GetSerialization(string form) =>
        !Root.TryGetProperty(form, out var element) ? null
        : element.ValueKind == JsonValueKind.String ? element.GetString()
        : element.GetRawText();

    /// <summary>
    /// Decodes the base64url value of the named member of the data file.
    /// </summary>
    private byte[] GetBytes(string name) =>
        BinaryTextEncoding.DecodeToArray(
            Root.GetProperty(name).GetString(),
            BinaryTextFormat.Base64UrlStrict
        );
}
