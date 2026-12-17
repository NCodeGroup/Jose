// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.SpecificationExamples;

/// <summary>
/// An example a specification publishes, read from its data file in the <c>SpecificationExamples</c> folder, which the
/// build copies beside the test assembly: its specification and section, its keys as JWKs, its payload and each
/// serialization the specification gives, as published, without the whitespace the specification adds for display.
/// </summary>
// The EdDsa tests hold a copy of the members of this class they call, in
// tests/NCode.Jose.EdDsa.Tests/SpecificationExamples/SpecificationExample.cs. A change to what a member both copies
// hold does is made to both.
internal sealed class SpecificationExample
{
    /// <summary>
    /// The name of the data file member that holds a JWE example's plaintext.
    /// </summary>
    private const string PlaintextMemberName = "plaintext";

    private SpecificationExample(string fileName, JsonElement root)
    {
        FileName = fileName;
        Root = root;
    }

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
    /// Gets the name of the example's data file, such as <c>rfc7515-appendix-a.1.json</c>.
    /// </summary>
    public string FileName { get; }

    /// <summary>
    /// Gets the JSON object the data file holds.
    /// </summary>
    public JsonElement Root { get; }

    /// <summary>
    /// Gets the example's payload, decoded from the base64url form the data file holds.
    /// </summary>
    public byte[] Payload =>
        BinaryTextEncoding.DecodeToArray(
            Root.GetProperty("payload").GetString(),
            BinaryTextFormat.Base64UrlStrict
        );

    /// <summary>
    /// Gets a value indicating whether the example is a JWE, one whose data file gives the plaintext its serializations
    /// encrypt.
    /// </summary>
    public bool IsEncrypted => Root.TryGetProperty(PlaintextMemberName, out _);

    /// <summary>
    /// Gets the plaintext the example's serializations encrypt, decoded from the base64url form the data file holds.
    /// </summary>
    public byte[] Plaintext =>
        BinaryTextEncoding.DecodeToArray(
            Root.GetProperty(PlaintextMemberName).GetString(),
            BinaryTextFormat.Base64UrlStrict
        );

    /// <summary>
    /// Gets the content encryption key the specification publishes for the example's serializations, decoded from the
    /// base64url form the data file holds.
    /// </summary>
    public byte[] ContentEncryptionKey =>
        BinaryTextEncoding.DecodeToArray(
            Root.GetProperty("cek").GetString(),
            BinaryTextFormat.Base64UrlStrict
        );

    /// <summary>
    /// Gets a value indicating whether the example's serializations leave out its payload.
    /// </summary>
    public bool IsDetached =>
        Root.TryGetProperty("detached", out var detached) && detached.GetBoolean();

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
    /// Creates the secret key a JWK holds, an <c>oct</c>, <c>RSA</c> or <c>EC</c> key with its private members, under
    /// the JWK's <c>kid</c> when it has one.
    /// </summary>
    public static SecretKey CreateKey(ISecretKeyFactory factory, JsonElement jwk)
    {
        var metadata = new KeyMetadata
        {
            KeyId = jwk.TryGetProperty("kid", out var kid) ? kid.GetString() : null,
        };
        switch (jwk.GetProperty("kty").GetString())
        {
            case "oct":
                return factory.CreateSymmetric(metadata, GetBytes(jwk, "k"));

            case "RSA":
            {
                var rsaParameters = new RSAParameters
                {
                    Modulus = GetBytes(jwk, "n"),
                    Exponent = GetBytes(jwk, "e"),
                    D = GetBytes(jwk, "d"),
                    P = GetBytes(jwk, "p"),
                    Q = GetBytes(jwk, "q"),
                    DP = GetBytes(jwk, "dp"),
                    DQ = GetBytes(jwk, "dq"),
                    InverseQ = GetBytes(jwk, "qi"),
                };
                using var rsa = RSA.Create(rsaParameters);
                return factory.CreateRsa(metadata, rsa);
            }

            case "EC":
            {
                var ecParameters = new ECParameters
                {
                    Curve = GetCurve(jwk.GetProperty("crv").GetString()),
                    Q = new ECPoint { X = GetBytes(jwk, "x"), Y = GetBytes(jwk, "y") },
                    D = GetBytes(jwk, "d"),
                };
                using var ecdsa = ECDsa.Create(ecParameters);
                return factory.CreateEcc(metadata, ecdsa);
            }

            case var kty:
                throw new NotSupportedException($"The key type '{kty}' is not supported.");
        }
    }

    /// <summary>
    /// Gets the example's serialization in the given form, <c>compact</c>, <c>flattened</c> or <c>general</c>, as the
    /// token text a serializer reads, or <see langword="null"/> when the specification gives none in that form.
    /// </summary>
    public string? GetSerialization(string form) =>
        !Root.TryGetProperty(form, out var element) ? null
        : element.ValueKind == JsonValueKind.String ? element.GetString()
        : element.GetRawText();

    /// <summary>
    /// Decodes the base64url value of the named JWK member.
    /// </summary>
    private static byte[] GetBytes(JsonElement jwk, string name) =>
        BinaryTextEncoding.DecodeToArray(
            jwk.GetProperty(name).GetString(),
            BinaryTextFormat.Base64UrlStrict
        );

    /// <summary>
    /// Gets the curve a JWK's <c>crv</c> names.
    /// </summary>
    private static ECCurve GetCurve(string? crv) =>
        crv switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => throw new NotSupportedException($"The curve '{crv}' is not supported."),
        };
}
