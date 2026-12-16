// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Jose;

/// <summary>
/// Provides the default implementation of <see cref="IRemoteKeyProver"/>. A signing key signs 32 random bytes through
/// the key management service with <see cref="SignatureAlgorithm.SignAsync"/>, which verifies the service's signature
/// with the key's public half. An SLH-DSA key signs 32 random bytes through the service, and the signature is verified
/// with the public half. An encryption key decrypts 32 random bytes that are encrypted to the public half as a
/// compact JWE (<c>A256GCM</c>). An ML-KEM key decapsulates a ciphertext that is encapsulated to the public half and
/// must give the same shared secret. A signature, a decryption or a decapsulation that does not prove the key is a
/// <see cref="RemoteKeyRefusedException"/>; any other failure propagates, a platform that lacks the key's algorithm
/// included.
/// </summary>
// See ADR-1575.
// See ADR-1578 decision 3.
// See ADR-1604 decisions 7 and 8 in NCodeGroup/Secrets.
internal sealed class DefaultRemoteKeyProver(
    IJoseSerializer joseSerializer,
    IAlgorithmCollectionProvider algorithmCollectionProvider
) : IRemoteKeyProver
{
    private const int ChallengeSizeBytes = 32;

    private IJoseSerializer JoseSerializer { get; } = joseSerializer;

    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <inheritdoc />
    public async ValueTask ProveAsync(SecretKey secretKey, CancellationToken cancellationToken)
    {
        var remoteKey =
            secretKey as IRemoteSecretKey
            ?? throw new ArgumentException(
                "The key is not held by a key management service.",
                nameof(secretKey)
            );

        var reference = remoteKey.Binding.Reference;
        var algorithmName = remoteKey.Binding.Algorithm.Algorithm;

        // An ML-KEM key's row is a key encapsulation row, whose algorithm names a parameter set that no registered
        // algorithm names, so the key's type selects its proof. See ADR-1604 decision 7 in NCodeGroup/Secrets.
        if (secretKey is MlKemSecretKey mlKemKey)
        {
            await ProveEncapsulationAsync(mlKemKey, remoteKey, reference, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        // No registered signature algorithm verifies an SLH-DSA signature, so the proof verifies it itself.
        if (secretKey is SlhDsaSecretKey slhDsaKey)
        {
            await ProveSlhDsaAsync(slhDsaKey, remoteKey, reference, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        // See ADR-1604 decision 8 in NCodeGroup/Secrets.
        if (secretKey is AkpSecretKey && !MLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "The platform's cryptography does not support ML-DSA."
            );
        }

        if (
            !AlgorithmCollectionProvider.Collection.TryGetKeyedAlgorithm(
                algorithmName,
                out var keyedAlgorithm,
                out _
            )
        )
        {
            throw NotRegistered(algorithmName);
        }

        switch (keyedAlgorithm)
        {
            case SignatureAlgorithm signatureAlgorithm:
                await ProveSigningAsync(secretKey, signatureAlgorithm, reference, cancellationToken)
                    .ConfigureAwait(false);
                break;

            case KeyManagementAlgorithm keyManagementAlgorithm:
                await ProveDecryptionAsync(
                        secretKey,
                        keyManagementAlgorithm,
                        reference,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                break;

            default:
                throw NotRegistered(algorithmName);
        }
    }

    private static RemoteKeyRefusedException NotRegistered(string algorithmName) =>
        new(
            $"The algorithm '{algorithmName}' is not a registered signature or key-management algorithm."
        );

    private static async ValueTask ProveSigningAsync(
        SecretKey key,
        SignatureAlgorithm signatureAlgorithm,
        RemoteKeyReference reference,
        CancellationToken cancellationToken
    )
    {
        using var challengeLease = BufferFactory.RentRandom(
            ChallengeSizeBytes,
            isSensitive: false,
            out Memory<byte> challenge
        );

        var signatureSizeBytes = signatureAlgorithm.GetSignatureSizeBytes(key.KeySizeBits);
        using var signatureLease = BufferFactory.Rent(
            signatureSizeBytes,
            isSensitive: false,
            out Memory<byte> signature
        );

        try
        {
            await signatureAlgorithm
                .SignAsync(key, challenge, signature, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is JoseException or CryptographicException)
        {
            var refusalMessage = SigningRefusalMessage(reference);
            throw new RemoteKeyRefusedException(refusalMessage, exception);
        }
    }

    /// <summary>
    /// Gets the message of the refusal of a key whose signature does not prove that it holds the private half.
    /// </summary>
    private static string SigningRefusalMessage(RemoteKeyReference reference) =>
        $"The key '{reference.KeyId}' of the remote key provider '{reference.Provider}' does not sign with the private half of the public key the service returned.";

    /// <summary>
    /// Proves an SLH-DSA key: has the service sign 32 random bytes and verifies the signature with the key's public
    /// half. A platform whose cryptography lacks SLH-DSA throws <see cref="PlatformNotSupportedException"/> before
    /// the service is called.
    /// </summary>
    // See ADR-1604 decisions 7 and 8 in NCodeGroup/Secrets.
    // .NET's SlhDsa and SlhDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but FIPS 205 fixes the
    // algorithm and RFC 9909 its encodings, as ADR-1597 in NCodeGroup/Secrets says of the key type. Remove the
    // suppression when SlhDsa loses [Experimental].
#pragma warning disable SYSLIB5006
    private static async ValueTask ProveSlhDsaAsync(
        SlhDsaSecretKey key,
        IRemoteSecretKey remoteKey,
        RemoteKeyReference reference,
        CancellationToken cancellationToken
    )
    {
        // Exporting the public half first throws PlatformNotSupportedException before the service is called.
        using var publicKey = key.ExportSlhDsa();
        var signatureSizeBytes = publicKey.Algorithm.SignatureSizeInBytes;

        using var challengeLease = BufferFactory.RentRandom(
            ChallengeSizeBytes,
            isSensitive: false,
            out Memory<byte> challenge
        );
        using var signatureLease = BufferFactory.Rent(
            signatureSizeBytes,
            isSensitive: false,
            out Memory<byte> signature
        );

        var refusalMessage = SigningRefusalMessage(reference);

        int bytesWritten;
        try
        {
            bytesWritten = await remoteKey
                .SignAsync(
                    remoteKey.Binding.Algorithm.Algorithm,
                    challenge,
                    signature,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is JoseException or CryptographicException)
        {
            throw new RemoteKeyRefusedException(refusalMessage, exception);
        }

        var isSignatureValid =
            bytesWritten == signatureSizeBytes
            && publicKey.VerifyData(challenge.Span, signature.Span);
        if (!isSignatureValid)
        {
            throw new RemoteKeyRefusedException(refusalMessage);
        }
    }
#pragma warning restore SYSLIB5006

    /// <summary>
    /// Proves a key that decrypts: encrypts a random challenge to the key as a JWE, decrypts it with the key, which
    /// asks its service, and requires the challenge back. The challenge is the plaintext of a JWE, so it and its
    /// decryption are sensitive.
    /// </summary>
    /// <param name="key">The key to prove.</param>
    /// <param name="keyManagementAlgorithm">The key management algorithm that wraps the content key.</param>
    /// <param name="reference">The reference of the remote key, which a refusal names.</param>
    /// <param name="cancellationToken">The token to cancel the proof.</param>
    /// <returns>A task that completes when the service decrypts the challenge.</returns>
    /// <exception cref="RemoteKeyRefusedException">The service fails to decrypt the challenge, or returns another
    /// plaintext.</exception>
    // See ADR-1575.
    private async ValueTask ProveDecryptionAsync(
        SecretKey key,
        KeyManagementAlgorithm keyManagementAlgorithm,
        RemoteKeyReference reference,
        CancellationToken cancellationToken
    )
    {
        // The challenge is the plaintext of a JWE, so it is rented as sensitive, as is its decryption (ADR-1693).
        using var challengeLease = BufferFactory.RentRandom(
            ChallengeSizeBytes,
            isSensitive: true,
            out Memory<byte> challenge
        );

        try
        {
            if (
                !AlgorithmCollectionProvider.Collection.TryGetAuthenticatedEncryptionAlgorithm(
                    AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
                    out var encryptionAlgorithm
                )
            )
            {
                throw new InvalidOperationException(
                    "The A256GCM content encryption algorithm is not registered."
                );
            }

            var encryptionCredentials = new JoseEncryptionCredentials(
                key,
                keyManagementAlgorithm,
                encryptionAlgorithm,
                null
            );
            var encryptionParameters = new JoseEncryptionParameters(encryptionCredentials);
            var token = await JoseSerializer
                .CreateEncoder(encryptionParameters)
                .EncodeAsync((ReadOnlyMemory<byte>)challenge, cancellationToken)
                .ConfigureAwait(false);

            using var payload = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
            var parsedToken = JoseSerializer.Parse(token);
            await JoseSerializer
                .DecodeAsync(parsedToken, key, payload, cancellationToken)
                .ConfigureAwait(false);

            if (!IsChallenge(payload.WrittenSpan, challenge.Span))
            {
                var refusalMessage = DecryptionRefusalMessage(reference);
                throw new RemoteKeyRefusedException(refusalMessage);
            }
        }
        catch (Exception exception) when (exception is JoseException or CryptographicException)
        {
            var refusalMessage = DecryptionRefusalMessage(reference);
            throw new RemoteKeyRefusedException(refusalMessage, exception);
        }
    }

    /// <summary>
    /// Proves an ML-KEM key: encapsulates a shared secret to the key's public half, has the service decapsulate the
    /// ciphertext, and requires the same shared secret. A platform whose cryptography lacks ML-KEM throws
    /// <see cref="PlatformNotSupportedException"/> before the service is called. The key's own decapsulation fails
    /// with an <see cref="IOException"/> for a shared secret of another length than the parameter set's, so the
    /// count it returns is always the secret's size.
    /// </summary>
    // See ADR-1604 decisions 7 and 8 in NCodeGroup/Secrets.
    private static async ValueTask ProveEncapsulationAsync(
        MlKemSecretKey key,
        IRemoteSecretKey remoteKey,
        RemoteKeyReference reference,
        CancellationToken cancellationToken
    )
    {
        // Exporting the public half first throws PlatformNotSupportedException before the service is called.
        using var publicKey = key.ExportMLKem();
        var sharedSecretSizeBytes = publicKey.Algorithm.SharedSecretSizeInBytes;

        using var ciphertextLease = BufferFactory.Rent(
            publicKey.Algorithm.CiphertextSizeInBytes,
            isSensitive: false,
            out Memory<byte> ciphertext
        );
        using var expectedLease = BufferFactory.Rent(
            sharedSecretSizeBytes,
            isSensitive: true,
            out Memory<byte> expectedSecret
        );
        publicKey.Encapsulate(ciphertext.Span, expectedSecret.Span);

        using var actualLease = BufferFactory.Rent(
            sharedSecretSizeBytes,
            isSensitive: true,
            out Memory<byte> actualSecret
        );

        var refusalMessage = EncapsulationRefusalMessage(reference);

        int bytesWritten;
        try
        {
            bytesWritten = await remoteKey
                .DecapsulateAsync(
                    remoteKey.Binding.Algorithm.Algorithm,
                    ciphertext,
                    actualSecret,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is JoseException or CryptographicException)
        {
            throw new RemoteKeyRefusedException(refusalMessage, exception);
        }

        var isSameSecret = CryptographicOperations.FixedTimeEquals(
            actualSecret.Span[..bytesWritten],
            expectedSecret.Span
        );
        if (!isSameSecret)
        {
            throw new RemoteKeyRefusedException(refusalMessage);
        }
    }

    /// <summary>
    /// Gets the message of the refusal of an ML-KEM key that does not decapsulate what its public half encapsulates.
    /// </summary>
    private static string EncapsulationRefusalMessage(RemoteKeyReference reference) =>
        $"The key '{reference.KeyId}' of the remote key provider '{reference.Provider}' does not decapsulate with the private half of the public key the service returned.";

    private static bool IsChallenge(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> challenge) =>
        CryptographicOperations.FixedTimeEquals(payload, challenge);

    private static string DecryptionRefusalMessage(RemoteKeyReference reference) =>
        $"The key '{reference.KeyId}' of the remote key provider '{reference.Provider}' does not decrypt with the private half of the public key the service returned.";
}
