// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Messages;
using NCode.Jose.Algorithms;

namespace NCode.Cose;

internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// Decrypts a <c>COSE_Encrypt0</c> or <c>COSE_Encrypt</c> message and writes the plaintext to the caller's buffer,
    /// unwrapping the content key of a recipient through its key distribution algorithm's asynchronous seam.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <param name="cancellationToken">A token to cancel the decryption.</param>
    /// <returns>What decrypted the message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or does not decrypt.</exception>
    // See ADR-1733.
    private async ValueTask<CoseDecryptedMessage> DecryptMessageAsync(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        IBufferWriter<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(plaintext);
        cancellationToken.ThrowIfCancellationRequested();

        var encrypted = ReadEncryptedMessage(message, parameters);
        if (encrypted.Parsed.MessageType == CoseMessageType.Encrypt0)
            return DecryptEncrypt0(encrypted, parameters, ref plaintext);

        return await DecryptEncryptAsync(encrypted, parameters, plaintext, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Decrypts a <c>COSE_Encrypt</c> message with the content key of the first recipient that one of the caller's
    /// keys unwraps asynchronously, and writes the plaintext to the caller's buffer.
    /// </summary>
    /// <param name="encrypted">The message, read and resolved.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <param name="cancellationToken">A token to cancel the decryption.</param>
    /// <returns>What decrypted the message, the recipient included.</returns>
    /// <exception cref="CoseException">No recipient uses a permitted algorithm, no key fits a recipient, or no key
    /// decrypts the message.</exception>
    // See ADR-1733.
    private async ValueTask<CoseDecryptedMessage> DecryptEncryptAsync(
        EncryptedMessage encrypted,
        CoseDecryptionParameters parameters,
        IBufferWriter<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        var algorithm = encrypted.Algorithm;
        var eligible = GetEligibleRecipients(
            encrypted.Parsed,
            parameters.ValidKeyDistributionAlgorithms
        );

        var sawCandidate = false;
        foreach (var (recipient, recipientBinding) in eligible)
        {
            var keyDistribution = (KeyManagementAlgorithm)recipientBinding.JoseAlgorithm;
            var candidates = SelectRecipientKeys(recipient, keyDistribution, algorithm, parameters);
            sawCandidate |= candidates.Count > 0;

            foreach (var candidate in candidates)
            {
                var contentKeySize = Math.Max(
                    recipient.Third.Length,
                    algorithm.ContentKeySizeBytes
                );
                using var lease = BufferFactory.Rent(
                    contentKeySize,
                    isSensitive: true,
                    out Memory<byte> contentKey
                );
                int written;
                if (keyDistribution is CoseEcdhAlgorithm { SupportsKeyWrapping: false } ecdh)
                {
                    written = algorithm.ContentKeySizeBytes;
                    if (
                        !TryDeriveEcdhKey(
                            ecdh,
                            recipient,
                            candidate,
                            parameters.SenderKeys,
                            encrypted.Binding.Algorithm.Identifier,
                            contentKey.Span[..written]
                        )
                    )
                        continue;
                }
                else if (keyDistribution is CoseEcdhAlgorithm ecdhWrap)
                {
                    // See ADR-1743: the key agreement is local, as a direct ECDH recipient's is.
                    written = UnwrapEcdhKey(
                        ecdhWrap,
                        recipient,
                        candidate,
                        parameters.SenderKeys,
                        contentKey.Span
                    );
                    if (written != algorithm.ContentKeySizeBytes)
                        continue;
                }
                else
                {
                    written = await CoseContentKeys
                        .TryUnwrapAsync(
                            keyDistribution,
                            candidate,
                            recipient.Third,
                            contentKey,
                            cancellationToken
                        )
                        .ConfigureAwait(false);
                    if (written != algorithm.ContentKeySizeBytes)
                        continue;
                }

                if (
                    TryDecrypt(
                        algorithm,
                        contentKey.Span[..written],
                        encrypted.Nonce.Span,
                        encrypted.Ciphertext.Span,
                        encrypted.Structure,
                        ref plaintext
                    )
                )
                    return CreateDecryptedMessage(
                        encrypted.Parsed,
                        encrypted.Binding,
                        recipient,
                        candidate
                    );
            }
        }

        throw CreateRecipientFailure(sawCandidate);
    }
}
