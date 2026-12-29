// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Cose.Algorithms;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Messages;

/// <summary>
/// Resolves the recipients of a <c>COSE_Mac</c> or <c>COSE_Encrypt</c> message and runs their key distribution
/// algorithms: direct use of the recipient key, AES key wrap and RSAES-OAEP key transport. None of the registered
/// algorithms reads a JOSE header or a recipient context, so an empty header is passed.
/// </summary>
// See ADR-1409.
internal static class CoseContentKeys
{
    /// <summary>
    /// Gets the empty JOSE header handed to the key distribution algorithms.
    /// </summary>
    public static JsonElement EmptyJoseHeader { get; } = JsonElement.Parse("{}");

    /// <summary>
    /// Resolves the key distribution algorithm of a recipient, from its protected bucket or else its unprotected one.
    /// </summary>
    /// <returns>The binding, or <c>null</c> with the reason the recipient is skipped.</returns>
    /// <exception cref="CoseException">The recipient names no algorithm.</exception>
    public static CoseAlgorithmBinding? ResolveRecipient(
        ParsedCoseLayer recipient,
        IReadOnlyCollection<int> permitted,
        ICoseAlgorithmCatalog catalog,
        out CoseRecipientSkip skip
    )
    {
        skip = CoseRecipientSkip.None;
        // See ADR-1735 decision 3: an ECDH recipient carries its algorithm in its protected bucket.
        if (
            !recipient.Protected.TryGetValue(CoseHeaderLabels.Algorithm, out var value)
            && !recipient.Unprotected.TryGetValue(CoseHeaderLabels.Algorithm, out value)
        )
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "A recipient names no algorithm."
            );

        if (value.TryGetTextString(out _))
        {
            skip = CoseRecipientSkip.Unsupported;
            return null;
        }

        if (
            !value.TryGetInt64(out var identifier)
            || identifier is < int.MinValue or > int.MaxValue
            || !CoseHeaderPolicy.IsPermitted(permitted, (int)identifier)
        )
        {
            skip = CoseRecipientSkip.NotPermitted;
            return null;
        }

        if (
            !catalog.TryGet((int)identifier, out var binding)
            || binding.Algorithm.Kind != CoseAlgorithmKind.KeyDistribution
        )
        {
            skip = CoseRecipientSkip.Unsupported;
            return null;
        }

        return binding;
    }

    /// <summary>
    /// Unwraps a content key with a candidate recipient key. Any failure of the key distribution algorithm means that
    /// the key does not yield the content key.
    /// </summary>
    public static bool TryUnwrap(
        KeyManagementAlgorithm algorithm,
        SecretKey key,
        ReadOnlySpan<byte> ciphertext,
        Span<byte> destination,
        out int written
    )
    {
        try
        {
            return algorithm.TryUnwrapKey(
                key,
                EmptyJoseHeader,
                ciphertext,
                destination,
                out written
            );
        }
        catch (Exception exception)
            when (exception
                    is JoseException
                        or CryptographicException
                        or ArgumentException
                        or InvalidOperationException
            )
        {
            written = 0;
            return false;
        }
    }

    /// <summary>
    /// Unwraps a content key with a candidate recipient key through the key distribution algorithm's asynchronous seam,
    /// so a remote key unwraps it in its key management service. A failure of the algorithm or of the key means that the
    /// key does not yield the content key; cancellation and any other exception, such as a transport failure of the
    /// service, propagate.
    /// </summary>
    /// <returns>The size of the content key, or 0 when the key does not yield one.</returns>
    // See ADR-1733.
    public static async ValueTask<int> TryUnwrapAsync(
        KeyManagementAlgorithm algorithm,
        SecretKey key,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> destination,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await algorithm
                .UnwrapKeyAsync(key, EmptyJoseHeader, ciphertext, destination, cancellationToken)
                .ConfigureAwait(false);
        }
        // A local algorithm throws InvalidOperationException for a malformed wrapped key, such as AES key wrap for a
        // ciphertext that is too short, so it means the key does not yield the content key.
        catch (Exception exception)
            when (exception
                    is JoseException
                        or CryptographicException
                        or ArgumentException
                        or InvalidOperationException
            )
        {
            return 0;
        }
    }

    /// <summary>
    /// Finds the key distribution algorithm of a recipient, ensuring that it is a registered key distribution algorithm
    /// that suits the key.
    /// </summary>
    public static bool TryGetKeyDistribution(
        CoseCredentials credentials,
        ICoseAlgorithmCatalog catalog,
        [NotNullWhen(true)] out KeyManagementAlgorithm? algorithm
    )
    {
        algorithm = null;
        if (
            !catalog.TryGet(credentials.Algorithm.Identifier, out var binding)
            || binding.Algorithm.Kind != CoseAlgorithmKind.KeyDistribution
            || binding.JoseAlgorithm is not KeyManagementAlgorithm candidate
            || !candidate.IsKeyCompatible(credentials.SecretKey)
        )
            return false;

        algorithm = candidate;
        return true;
    }
}
