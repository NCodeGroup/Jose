// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Unicode;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cwt;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.SdJwt;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the services every target reads through, the keys that sign, authenticate and encrypt every seed, and the
/// helpers the targets share.
/// </summary>
// See ADR-1692 decision 3.
internal static class FuzzServices
{
    /// <summary>
    /// The identifier of the symmetric key, which every seed's header names.
    /// </summary>
    public const string KeyId = "fuzz-key";

    /// <summary>
    /// Gets the services of the packages, which the targets read through.
    /// </summary>
    private static ServiceProvider Provider { get; } = CreateProvider();

    /// <summary>
    /// Gets the symmetric key that signs, authenticates and encrypts every seed.
    /// </summary>
    public static SymmetricSecretKey Key { get; } = CreateKey();

    /// <summary>
    /// Gets the credentials that sign a seed with HS256 and <see cref="Key"/>.
    /// </summary>
    public static JoseSigningCredentials Hs256 { get; } = CreateHs256();

    /// <summary>
    /// Gets the P-256 key that signs the seeds whose issuer refuses a symmetric key.
    /// </summary>
    public static EccSecretKey EcKey { get; } = CreateEcKey();

    /// <summary>
    /// Gets a service of the packages.
    /// </summary>
    /// <typeparam name="T">The type of the service.</typeparam>
    /// <returns>The service.</returns>
    public static T Get<T>()
        where T : notnull => Provider.GetRequiredService<T>();

    /// <summary>
    /// Runs one read of a target and ignores the exception that the read's documentation names, and the known findings
    /// of that target.
    /// </summary>
    /// <param name="target">The name of the target, which scopes the known findings that pass.</param>
    /// <param name="read">The read of the input.</param>
    /// <param name="isDocumented">Gets whether the read's documentation names the exception it threw.</param>
    public static void Attempt(string target, Action read, Func<Exception, bool> isDocumented)
    {
        try
        {
            read();
        }
        catch (Exception exception)
            when (isDocumented(exception) || KnownFindings.Matches(target, exception))
        {
            // The read refused the input as its documentation says it does, or as a known finding of the target does.
        }
    }

    /// <summary>
    /// Waits for an operation that returns a value.
    /// </summary>
    /// <typeparam name="T">The type of the value the operation returns.</typeparam>
    /// <param name="operation">The operation, which receives a token that is never canceled.</param>
    /// <returns>The value the operation returned.</returns>
    public static T Wait<T>(Func<CancellationToken, ValueTask<T>> operation)
    {
        var task = operation(CancellationToken.None).AsTask();
        // A libFuzzer target is synchronous and runs on no synchronization context, and these operations reach
        // no network, so blocking on one is safe here alone. See ADR-1692 decision 1.
#pragma warning disable RS0030
        return task.GetAwaiter().GetResult();
#pragma warning restore RS0030
    }

    /// <summary>
    /// Decodes the input as UTF-8 text, as the parsers of text read it.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    /// <param name="text">When this method returns <see langword="true"/>, the decoded text.</param>
    /// <returns><see langword="true"/> when the input is valid UTF-8; otherwise, <see langword="false"/>.</returns>
    public static bool TryDecodeText(ReadOnlySpan<byte> input, [NotNullWhen(true)] out string? text)
    {
        if (!Utf8.IsValid(input))
        {
            text = null;
            return false;
        }

        text = SecureEncoding.UTF8.GetString(input);
        return true;
    }

    /// <summary>
    /// Creates the services of the packages.
    /// </summary>
    /// <returns>The service provider.</returns>
    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary().AddSdJwt();
        jose.AddCoseLibrary().AddCwtLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Creates the symmetric key.
    /// </summary>
    /// <returns>The key.</returns>
    private static SymmetricSecretKey CreateKey() =>
        // The hash of a fixed label is no secret: the key signs only the harness's inputs.
        Get<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = KeyId },
                SHA256.HashData("NCode.Jose.Fuzz key"u8)
            );

    /// <summary>
    /// Creates the credentials that sign with HS256.
    /// </summary>
    /// <returns>The credentials.</returns>
    /// <exception cref="InvalidOperationException">The HS256 algorithm is not registered.</exception>
    private static JoseSigningCredentials CreateHs256() =>
        Get<IAlgorithmCollectionProvider>()
            .Collection.TryGetSignatureAlgorithm("HS256", out var hs256)
            ? new JoseSigningCredentials(Key, hs256)
            : throw new InvalidOperationException("HS256 is not registered.");

    /// <summary>
    /// Creates the P-256 key from a scalar that is the hash of a fixed label.
    /// </summary>
    /// <returns>The key.</returns>
    private static EccSecretKey CreateEcKey()
    {
        var scalar = SHA256.HashData("NCode.Jose.Fuzz EC key"u8);
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportParameters(
            new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = scalar }
        );
        return Get<ISecretKeyFactory>().CreateEcc(new KeyMetadata { KeyId = "fuzz-ec" }, ecdsa);
    }
}
