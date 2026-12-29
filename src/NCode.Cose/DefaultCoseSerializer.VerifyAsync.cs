// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Messages;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose;

internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// Verifies a message as <see cref="VerifyMessage"/> does, but unwraps a <c>COSE_Mac</c> recipient's MAC key
    /// asynchronously.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <param name="cancellationToken">A token passed to the key service that unwraps a recipient's MAC key.</param>
    /// <returns>The verified message.</returns>
    // See ADR-1739.
    private async ValueTask<CoseVerifiedMessage> VerifyMessageAsync(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);
        cancellationToken.ThrowIfCancellationRequested();

        var parsed = ReadVerifiableMessage(message, parameters);
        if (parsed.MessageType != CoseMessageType.Mac)
            return VerifyParsedMessage(parsed, parameters);

        return await VerifyMacAsync(parsed, parameters, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Verifies a <c>COSE_Mac</c> message as <see cref="VerifyMac"/> does, but unwraps each MAC key asynchronously.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <param name="cancellationToken">A token passed to the key service that unwraps a recipient's MAC key.</param>
    /// <returns>The verified message, the recipient included.</returns>
    // See ADR-1739.
    private async ValueTask<CoseVerifiedMessage> VerifyMacAsync(
        ParsedCoseMessage parsed,
        CoseVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var mac = ReadMacMessage(parsed, parameters);
        var eligible = GetEligibleRecipients(parsed, parameters.ValidKeyDistributionAlgorithms);

        var sawCandidate = false;
        foreach (var (recipient, recipientBinding) in eligible)
        {
            var keyDistribution = (KeyManagementAlgorithm)recipientBinding.JoseAlgorithm;
            var candidates = SelectMacRecipientKeys(
                recipient,
                keyDistribution,
                mac.Algorithm,
                parameters
            );
            sawCandidate |= candidates.Count > 0;

            foreach (var candidate in candidates)
            {
                var macKey = await GetMacKeyAsync(
                        mac,
                        keyDistribution,
                        candidate,
                        recipient,
                        parameters.SenderKeys,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                if (
                    macKey is not null
                    && TagMatches(mac.Binding, macKey, mac.Structure, parsed.Authenticator.Span)
                )
                    return CreateMacVerifiedMessage(mac, recipient, candidate);
            }
        }

        throw CreateMacRecipientFailure(sawCandidate);
    }

    /// <summary>
    /// Gets the MAC key a candidate key yields for a <c>COSE_Mac</c> recipient as <see cref="TryGetMacKey"/> does, but
    /// unwraps it asynchronously.
    /// </summary>
    /// <param name="mac">The message.</param>
    /// <param name="keyDistribution">The recipient's key distribution algorithm.</param>
    /// <param name="candidate">The candidate key.</param>
    /// <param name="recipient">The recipient.</param>
    /// <param name="senderKeys">The sender keys the verifier accepts for an ECDH-SS recipient.</param>
    /// <param name="cancellationToken">A token passed to the key service that unwraps the MAC key.</param>
    /// <returns>The MAC key, or <see langword="null"/> when the candidate yields none.</returns>
    // See ADR-1739 and ADR-1742.
    private async ValueTask<SecretKey?> GetMacKeyAsync(
        MacMessage mac,
        KeyManagementAlgorithm keyDistribution,
        SecretKey candidate,
        ParsedCoseLayer recipient,
        IReadOnlyCollection<SecretKey> senderKeys,
        CancellationToken cancellationToken
    )
    {
        if (keyDistribution is CoseEcdhAlgorithm { SupportsKeyWrapping: false } ecdh)
            return DeriveEcdhMacKey(mac, ecdh, candidate, recipient, senderKeys);

        if (!keyDistribution.SupportsKeyWrapping)
            return candidate;

        var contentKeySize = Math.Max(recipient.Third.Length, 1);
        using var lease = BufferFactory.Rent(
            contentKeySize,
            isSensitive: true,
            out Memory<byte> contentKey
        );
        // See ADR-1743: the key agreement is local, as a direct ECDH recipient's is.
        if (keyDistribution is CoseEcdhAlgorithm ecdhWrap)
        {
            var unwrapped = UnwrapEcdhKey(
                ecdhWrap,
                recipient,
                candidate,
                senderKeys,
                contentKey.Span
            );
            return unwrapped == 0
                ? null
                : CreateMacKey(mac.Algorithm, contentKey.Span[..unwrapped]);
        }

        var written = await CoseContentKeys
            .TryUnwrapAsync(
                keyDistribution,
                candidate,
                recipient.Third,
                contentKey,
                cancellationToken
            )
            .ConfigureAwait(false);
        if (written == 0)
            return null;

        return CreateMacKey(mac.Algorithm, contentKey.Span[..written]);
    }
}
