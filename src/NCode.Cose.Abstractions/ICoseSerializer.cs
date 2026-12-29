// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Reads and writes CBOR Object Signing and Encryption (COSE) messages (RFC 9052). Reading is strict and bounded, and
/// writing is deterministic.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1409.
[PublicAPI]
public interface ICoseSerializer
{
    /// <summary>
    /// Reads the type and the headers of a message without verifying it. The result carries no content.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="untaggedMessageType">The type of the message when it carries no tag, or <c>null</c> to refuse an
    /// untagged message.</param>
    /// <returns>The type and headers of the message.</returns>
    /// <exception cref="CoseException">The message is malformed or exceeds a limit.</exception>
    CoseMessageInfo Inspect(ReadOnlyMemory<byte> message, CoseMessageType? untaggedMessageType);

    /// <summary>
    /// Signs content as a <c>COSE_Sign1</c> message.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="credentials">The signing key and its signature algorithm.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded message.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered signature algorithm, the key does not suit
    /// it, or a header parameter is owned by the library or invalid.</exception>
    ValueTask<byte[]> EncodeSign1Async(
        ReadOnlyMemory<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Signs content as a <c>COSE_Sign</c> message with one signature per signer.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="signers">The signers; at least one.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded message.</returns>
    /// <exception cref="ArgumentException">There is no signer or too many, an algorithm is not a registered signature
    /// algorithm, a key does not suit its algorithm, or a header parameter is owned by the library or
    /// invalid.</exception>
    ValueTask<byte[]> EncodeSignAsync(
        ReadOnlyMemory<byte> content,
        IReadOnlyList<CoseSigner> signers,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Verifies a signed or authenticated message and returns its content. The algorithm must be one the caller permits
    /// and must be protected, and the signature or authentication code must verify with one of the caller's keys.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <returns>The verified message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or does not verify.</exception>
    CoseVerifiedMessage Verify(ReadOnlyMemory<byte> message, CoseVerificationParameters parameters);

    /// <summary>
    /// Verifies a signed or authenticated message as <see cref="Verify"/> does, but unwraps a <c>COSE_Mac</c>
    /// recipient's MAC key asynchronously, so a remote recipient key unwraps it. The default implementation calls
    /// <see cref="Verify"/>, which uses local keys only.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <param name="cancellationToken">A token to cancel the verification.</param>
    /// <returns>The verified message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or does not verify.</exception>
    // See ADR-1739.
    ValueTask<CoseVerifiedMessage> VerifyAsync(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var verified = Verify(message, parameters);
        return ValueTask.FromResult(verified);
    }

    /// <summary>
    /// Authenticates content as a <c>COSE_Mac0</c> message with a key the recipient already knows.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="credentials">The symmetric key and its message authentication code algorithm.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered message authentication code algorithm, the
    /// key does not suit it, or a header parameter is owned by the library or invalid.</exception>
    byte[] EncodeMac0(
        ReadOnlySpan<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters
    );

    /// <summary>
    /// Authenticates content as a <c>COSE_Mac</c> message whose key reaches the recipients directly or wrapped.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="recipients">The message authentication code algorithm and the recipients.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    /// <exception cref="ArgumentException">An algorithm is not registered for its use, a key does not suit its
    /// algorithm, a direct recipient is not alone, or a header parameter is owned by the library or
    /// invalid.</exception>
    byte[] EncodeMac(
        ReadOnlySpan<byte> content,
        CoseRecipients recipients,
        CoseEncodingParameters parameters
    );

    /// <summary>
    /// Encrypts content as a <c>COSE_Encrypt0</c> message with a key the recipient already knows.
    /// </summary>
    /// <param name="content">The plaintext.</param>
    /// <param name="credentials">The symmetric key and its content encryption algorithm.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered content encryption algorithm, the key is
    /// not exactly the size the algorithm needs, or a header parameter is owned by the library or invalid.</exception>
    byte[] EncodeEncrypt0(
        ReadOnlySpan<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters
    );

    /// <summary>
    /// Encrypts content as a <c>COSE_Encrypt</c> message whose content key reaches the recipients directly or wrapped.
    /// </summary>
    /// <param name="content">The plaintext.</param>
    /// <param name="recipients">The content encryption algorithm and the recipients.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    /// <exception cref="ArgumentException">An algorithm is not registered for its use, a key does not suit its
    /// algorithm, a direct recipient is not alone, or a header parameter is owned by the library or
    /// invalid.</exception>
    byte[] EncodeEncrypt(
        ReadOnlySpan<byte> content,
        CoseRecipients recipients,
        CoseEncodingParameters parameters
    );

    /// <summary>
    /// Decrypts an encrypted message and returns its plaintext. The algorithm must be one the caller permits and must
    /// be protected, and the authentication tag must verify with one of the caller's keys; the plaintext is returned
    /// only when it does, as an array the caller owns. To hold the plaintext in a buffer of your own, such as a
    /// sensitive one, call the overload that takes a writer.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <returns>The decrypted message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or does not decrypt.</exception>
    CoseVerifiedMessage Decrypt(ReadOnlyMemory<byte> message, CoseDecryptionParameters parameters);

    /// <summary>
    /// Decrypts an encrypted message and writes its plaintext to a writer the caller owns, such as one over a sensitive
    /// buffer. The algorithm must be one the caller permits and must be protected, and the authentication tag must
    /// verify with one of the caller's keys; the plaintext is written only when it does, and a key that fails writes
    /// nothing.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="plaintext">The writer that receives the plaintext, passed by reference, so a struct writer
    /// advances in place.</param>
    /// <typeparam name="TWriter">The type of the writer, which may be a ref struct.</typeparam>
    /// <returns>What decrypted the message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or does not decrypt.</exception>
    // See ADR-1693.
    CoseDecryptedMessage Decrypt<TWriter>(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        ref TWriter plaintext
    )
        where TWriter : IBufferWriter<byte>, allows ref struct;

    /// <summary>
    /// Decrypts an encrypted message as <see cref="Decrypt(ReadOnlyMemory{byte}, CoseDecryptionParameters)"/> does,
    /// but unwraps a <c>COSE_Encrypt</c> recipient's content key asynchronously, so a remote recipient key unwraps it.
    /// The default implementation calls the synchronous overload, which uses local keys only.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="cancellationToken">A token to cancel the decryption.</param>
    /// <returns>The decrypted message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or does not decrypt.</exception>
    // See ADR-1733.
    ValueTask<CoseVerifiedMessage> DecryptAsync(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var decrypted = Decrypt(message, parameters);
        return ValueTask.FromResult(decrypted);
    }

    /// <summary>
    /// Decrypts an encrypted message to a writer the caller owns as the synchronous overload that takes a writer does,
    /// but unwraps a <c>COSE_Encrypt</c> recipient's content key asynchronously, so a remote recipient key unwraps it.
    /// The default implementation calls the synchronous overload, which uses local keys only.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="plaintext">The writer that receives the plaintext; a key that fails writes nothing.</param>
    /// <param name="cancellationToken">A token to cancel the decryption.</param>
    /// <returns>What decrypted the message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or does not decrypt.</exception>
    // See ADR-1733.
    ValueTask<CoseDecryptedMessage> DecryptAsync(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        IBufferWriter<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var writer = plaintext;
        var decrypted = Decrypt(message, parameters, ref writer);
        return ValueTask.FromResult(decrypted);
    }

    /// <summary>
    /// Verifies each version 2 countersignature (RFC 9338) of the body, of each signature and of each full
    /// countersignature of a message of any type, and reports each as verified or failed. It verifies neither the
    /// message nor its recipients' countersignatures.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts of the countersignatures.</param>
    /// <returns>One result per countersignature, and none when the message carries none.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or its detached content is missing or
    /// supplied twice.</exception>
    // See ADR-1655.
    IReadOnlyList<CoseCountersignatureResult> VerifyCountersignatures(
        ReadOnlyMemory<byte> message,
        CoseCountersignatureParameters parameters
    );

    /// <summary>
    /// Adds a full version 2 countersignature (RFC 9338) to a layer of an encoded message and returns the message with
    /// only that layer's unprotected header bucket changed. It verifies nothing of the message.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered signature algorithm, the key does not suit
    /// it, a header parameter is owned by the library or invalid, the message lacks the target, or the message already
    /// carries the configured maximum of countersignatures.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    // See ADR-1655.
    ValueTask<byte[]> CountersignAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Adds an abbreviated version 2 countersignature (RFC 9338) to a layer of an encoded message and returns the
    /// message with only that layer's unprotected header bucket changed. It verifies nothing of the message. An
    /// abbreviated countersignature carries no header: its verifier names the algorithm, and a layer holds one at most.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="credentials">The countersigner's key and its signature algorithm.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered signature algorithm, the key does not suit
    /// it, the message lacks the target, the target already holds an abbreviated countersignature, or the message
    /// already carries the configured maximum of countersignatures.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    // See ADR-1655.
    ValueTask<byte[]> CountersignAbbreviatedAsync(
        ReadOnlyMemory<byte> message,
        CoseCredentials credentials,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Creates a full version 2 countersignature (RFC 9338) of a layer of an encoded message and returns it alone, as a
    /// standalone <c>COSE_Countersignature</c> under CBOR tag 19, leaving the message as it is. It verifies nothing of
    /// the message.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded standalone countersignature.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered signature algorithm, the key does not suit
    /// it, a header parameter is owned by the library or invalid, the message lacks the target, or the message already
    /// carries the configured maximum of countersignatures.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    // See ADR-1670.
    ValueTask<byte[]> CountersignStandaloneAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Verifies a standalone version 2 countersignature (RFC 9338), a <c>COSE_Countersignature</c> under CBOR tag 19,
    /// against the layer of a message that the verifier names, and reports it as verified or failed. It verifies nothing
    /// of the message.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersignature">The encoded standalone countersignature.</param>
    /// <param name="target">The layer the countersignature counters, which it doesn't carry.</param>
    /// <param name="parameters">What the verifier accepts of the countersignature.</param>
    /// <returns>The result, at index 0.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid, or the message lacks the target.</exception>
    /// <exception cref="CoseException">The message or the countersignature is malformed or exceeds a limit, or the
    /// content of the message is detached and missing, or supplied twice.</exception>
    // See ADR-1670.
    CoseCountersignatureResult VerifyStandaloneCountersignature(
        ReadOnlyMemory<byte> message,
        ReadOnlyMemory<byte> countersignature,
        CoseCountersignatureTarget target,
        CoseCountersignatureParameters parameters
    );

    /// <summary>
    /// Adds a standalone version 2 countersignature (RFC 9338), a <c>COSE_Countersignature</c> under CBOR tag 19, to the
    /// layer of an encoded message that it counters, and returns the message with only that layer's unprotected header
    /// bucket changed. It verifies neither the message nor the countersignature.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersignature">The encoded standalone countersignature.</param>
    /// <param name="target">The layer the countersignature counters, which it doesn't carry.</param>
    /// <param name="untaggedMessageType">The type to assume when the message carries no tag, or <c>null</c> to refuse
    /// an untagged message.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The message lacks the target, or already carries the configured maximum of
    /// countersignatures.</exception>
    /// <exception cref="CoseException">The message or the countersignature is malformed or exceeds a limit.</exception>
    // See ADR-1670.
    byte[] AttachCountersignature(
        ReadOnlyMemory<byte> message,
        ReadOnlyMemory<byte> countersignature,
        CoseCountersignatureTarget target,
        CoseMessageType? untaggedMessageType
    );

    /// <summary>
    /// Decodes a CBOR map with integer and text labels, such as a CBOR Web Token claims set, under the size, depth and
    /// strictness rules of the library.
    /// </summary>
    /// <param name="encodedMap">The encoded map.</param>
    /// <returns>The entries of the map.</returns>
    /// <exception cref="CoseException">The map is malformed or exceeds a limit.</exception>
    IReadOnlyDictionary<CoseLabel, CoseValue> DecodeMap(ReadOnlyMemory<byte> encodedMap);

    /// <summary>
    /// Encodes a CBOR map with its entries in deterministic order (RFC 8949 §4.2.1).
    /// </summary>
    /// <param name="map">The entries.</param>
    /// <returns>The encoded map.</returns>
    /// <exception cref="ArgumentException">A value is not a definite-length item within the nesting limit.</exception>
    byte[] EncodeMap(IReadOnlyDictionary<CoseLabel, CoseValue> map);
}
