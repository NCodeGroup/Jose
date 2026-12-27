// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>jwk</c> target: a JWK or a JWK Set, parsed and read into public key material as a key set reader
/// reads it.
/// </summary>
// See ADR-1692 decision 3: the JWK parsers and the projections refuse a key with an ArgumentException, and a
// projection of a key type with no public key with a NotSupportedException.
internal static class JwkTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "jwk";

    /// <summary>
    /// Parses the input as a JWK and as a JWK Set, and reads the public key material of the keys it holds.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzServices.TryDecodeText(input, out var text))
            return;

        FuzzServices.Attempt(Name, () => JsonWebKey.Parse(text), IsDocumented);
        FuzzServices.Attempt(Name, () => JsonWebKeySet.Parse(text), IsDocumented);

        JsonElement element;
        try
        {
            element = JsonElement.Parse(text);
        }
        catch (JsonException)
        {
            // The harness's own parse, not the packages': the input is not JSON.
            return;
        }

        // The lookup of keys below throws outside any Attempt on text that escapes a UTF-16 surrogate that is not half
        // of a pair, and the projections read such text as any JsonElement reader does. The parsers above refuse it,
        // so the harness skips it.
        var utf8Json = JsonMarshal.GetRawUtf8Value(element);
        if (JsonElements.HasUnpairedSurrogateEscape(utf8Json))
            return;

        if (
            element.ValueKind == JsonValueKind.Object
            && element.TryGetProperty("keys", out var keys)
            && keys.ValueKind == JsonValueKind.Array
        )
        {
            foreach (var key in keys.EnumerateArray())
                FuzzServices.Attempt(Name, () => ReadPublicKey(key), IsDocumented);
        }
        else
        {
            FuzzServices.Attempt(Name, () => ReadPublicKey(element), IsDocumented);
        }
    }

    /// <summary>
    /// Writes the seeds: the public JWK of an RSA key, of a P-256 key, where supported of an ML-DSA key, and of the
    /// harness's Ed25519 and X25519 keys, a JWK Set of them, and the public JWK of a secp256k1 key.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that is already complete.</returns>
    /// <exception cref="InvalidOperationException">A key type of the seeds has no projection.</exception>
    public static ValueTask WriteSeedsAsync(SeedWriter seeds, CancellationToken cancellationToken)
    {
        var factory = FuzzServices.Get<ISecretKeyFactory>();
        var catalog = FuzzServices.Get<IJsonWebKeyProjectionCatalog>();
        var jwks = new List<JsonWebKey>();

        using var rsa = RSA.Create(2048);
        var rsaKey = factory.CreateRsa(new KeyMetadata { KeyId = "rsa" }, rsa);
        jwks.Add(ExportPublicKey(catalog, rsaKey));

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecKey = factory.CreateEcc(new KeyMetadata { KeyId = "ec" }, ecdsa);
        jwks.Add(ExportPublicKey(catalog, ecKey));

        if (MLDsa.IsSupported)
        {
            using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            var akpKey = factory.CreateAkp(new KeyMetadata { KeyId = "ml-dsa" }, mlDsa);
            jwks.Add(ExportPublicKey(catalog, akpKey));
        }

        jwks.Add(ExportPublicKey(catalog, FuzzServices.Ed25519Key));
        jwks.Add(ExportPublicKey(catalog, FuzzServices.X25519Key));

        foreach (var jwk in jwks)
            seeds.Write($"{jwk.KeyId}.json", jwk.ToJsonString());

        seeds.Write("set.json", new JsonWebKeySet(jwks).ToJsonString());

        // The public point of a secp256k1 key that `openssl ecparam -name secp256k1 -genkey` made once and whose
        // scalar was discarded: x and y are the two halves of the last 64 bytes of
        // `openssl ec -pubout -outform DER`. It is text because not every platform creates a secp256k1 key.
        seeds.Write(
            "secp256k1.json",
            """{"kty":"EC","kid":"secp256k1","crv":"secp256k1","x":"3nxZZErmf1Xiu_0Mhfcs2FGn5nzD-nQ2BNLF9dByOco","y":"HklqUI8Sxqv4BF8tKe63oG6ZHtPqRGB0FEQmWSjqCEA"}"""
        );
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Reads the public key material of a JWK as a key set reader reads it.
    /// </summary>
    /// <param name="element">The JWK, a JSON element.</param>
    /// <returns>The public key material, or <see langword="null"/> when the key type has no projection.</returns>
    private static SecretKeyImportParameters? ReadPublicKey(JsonElement element)
    {
        var catalog = FuzzServices.Get<IJsonWebKeyProjectionCatalog>();
        return
            catalog.TryCreateJsonWebKey(element, out _, out var projection)
            && projection is not null
            ? projection.ReadPublicKey(element)
            : null;
    }

    /// <summary>
    /// Exports the public JWK of a key.
    /// </summary>
    /// <param name="catalog">The catalog of the JWK projections.</param>
    /// <param name="key">The key.</param>
    /// <returns>The public JWK.</returns>
    /// <exception cref="InvalidOperationException">The key's type has no projection or no public key.</exception>
    private static JsonWebKey ExportPublicKey(
        IJsonWebKeyProjectionCatalog catalog,
        SecretKey key
    ) =>
        catalog.TryGet(key.KeyType, out var projection)
            ? projection.ExportPublicKey(key)
                ?? throw new InvalidOperationException($"The key '{key.KeyId}' has no public key.")
            : throw new InvalidOperationException(
                $"The key type of '{key.KeyId}' has no projection."
            );

    /// <summary>
    /// Gets whether the documentation of the JWK parsers and projections names an exception.
    /// </summary>
    /// <param name="exception">The exception the read threw.</param>
    /// <returns>
    /// <see langword="true"/> for an <see cref="ArgumentException"/> of that exact type, or a
    /// <see cref="NotSupportedException"/>; otherwise, <see langword="false"/>.
    /// </returns>
    private static bool IsDocumented(Exception exception) =>
        exception.GetType() == typeof(ArgumentException) || exception is NotSupportedException;
}
