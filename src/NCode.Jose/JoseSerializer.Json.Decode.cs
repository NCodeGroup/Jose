// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Secrets.Keys;

namespace NCode.Jose;

partial class JoseSerializer
{
    private static bool IsJsonSerialized(string token)
    {
        foreach (var ch in token)
        {
            if (char.IsWhiteSpace(ch))
                continue;

            return ch == '{';
        }

        return false;
    }

    /// <summary>
    /// Parses a JWS or JWE in the JSON serialization and computes its header, refusing one that carries more
    /// signatures or recipients than the options allow before any of their headers is read.
    /// </summary>
    /// <param name="token">The JWS or JWE in the JSON serialization.</param>
    /// <returns>The parsed token.</returns>
    /// <exception cref="JoseException">The token is not valid JSON, escapes a UTF-16 surrogate that is not half of a
    /// pair, is malformed, or carries more signatures or recipients than the options allow.</exception>
    // See ADR-1690 decision 8. System.Text.Json checks a string's escapes only when the string is read, so the token is
    // checked whole before any of its members is read.
    private JsonJoseToken ParseJson(string token)
    {
        JsonElement root;
        try
        {
            root = JsonElement.Parse(token);
        }
        catch (JsonException exception)
        {
            throw new JoseException("The JOSE JSON serialization is not valid JSON.", exception);
        }

        var utf8Json = JsonMarshal.GetRawUtf8Value(root);
        if (JsonElements.HasUnpairedSurrogateEscape(utf8Json))
            throw new JoseException(
                "The JOSE JSON serialization escapes a UTF-16 surrogate that is not half of a pair."
            );

        if (root.ValueKind != JsonValueKind.Object)
            throw new JoseException("The JOSE JSON serialization must be a JSON object.");

        if (root.TryGetProperty(JoseClaimNames.Json.Ciphertext, out _))
        {
            ThrowIfTooManyRecipients(root);

            var format = root.TryGetProperty(JoseClaimNames.Json.Recipients, out _)
                ? JoseSerializationFormat.General
                : JoseSerializationFormat.Flattened;
            var jweHeader = ComputeJweHeader(root);
            return new JsonJoseToken(JoseProtectionTypes.Jwe, format, token, root, jweHeader);
        }

        if (root.TryGetProperty(JoseClaimNames.Json.Signatures, out _))
        {
            ThrowIfTooManySignatures(root);

            var jwsHeader = ComputeJwsHeader(root);
            return new JsonJoseToken(
                JoseProtectionTypes.Jws,
                JoseSerializationFormat.General,
                token,
                root,
                jwsHeader
            );
        }

        if (root.TryGetProperty(JoseClaimNames.Json.Signature, out _))
        {
            var jwsHeader = ComputeJwsHeader(root);
            return new JsonJoseToken(
                JoseProtectionTypes.Jws,
                JoseSerializationFormat.Flattened,
                token,
                root,
                jwsHeader
            );
        }

        throw new JoseException("The JOSE JSON serialization is neither a recognized JWS nor JWE.");
    }

    /// <summary>
    /// Computes the header of a JWS in the JSON serialization by merging the protected header and the unprotected
    /// header of its first signature, or of the JWS itself when its <c>signatures</c> member is missing or is not an
    /// array.
    /// </summary>
    /// <param name="root">The JWS in the JSON serialization.</param>
    /// <returns>The merged header.</returns>
    /// <exception cref="JoseException">The first element of the <c>signatures</c> member is not a JSON object, or the
    /// two headers name the same parameter.</exception>
    private static JsonElement ComputeJwsHeader(JsonElement root)
    {
        var signature = root;
        if (
            root.TryGetProperty(JoseClaimNames.Json.Signatures, out var signatures)
            && signatures.ValueKind == JsonValueKind.Array
        )
        {
            signature = default;
            foreach (var element in signatures.EnumerateArray())
            {
                ThrowIfSignatureIsNotObject(element);

                signature = element;
                break;
            }
        }

        var protectedHeader =
            signature.ValueKind == JsonValueKind.Object
            && signature.TryGetPropertyValue<string>(
                JoseClaimNames.Json.Protected,
                out var encodedProtected
            )
                ? DeserializeHeader(encodedProtected)
                : default;

        var unprotectedHeader =
            signature.ValueKind == JsonValueKind.Object
            && signature.TryGetProperty(JoseClaimNames.Json.Header, out var unprotectedElement)
                ? unprotectedElement
                : default;

        return MergeHeaders(protectedHeader, unprotectedHeader);
    }

    /// <summary>
    /// Computes the header of a JWE in the JSON serialization by merging its protected header, its shared unprotected
    /// header and the unprotected header of its first recipient, in that order.
    /// </summary>
    /// <param name="root">The JWE in the JSON serialization.</param>
    /// <returns>The merged header.</returns>
    /// <exception cref="JoseException">The first element of the <c>recipients</c> member is not a JSON object, or two
    /// of the headers name the same parameter.</exception>
    private static JsonElement ComputeJweHeader(JsonElement root)
    {
        var encodedProtected = root.TryGetPropertyValue<string>(
            JoseClaimNames.Json.Protected,
            out var protectedValue
        )
            ? protectedValue
            : string.Empty;
        var protectedHeader =
            encodedProtected.Length > 0 ? DeserializeHeader(encodedProtected) : default;

        var sharedUnprotected = root.TryGetProperty(
            JoseClaimNames.Json.Unprotected,
            out var sharedElement
        )
            ? sharedElement
            : default;

        var recipientHeader = default(JsonElement);
        if (
            root.TryGetProperty(JoseClaimNames.Json.Recipients, out var recipients)
            && recipients.ValueKind == JsonValueKind.Array
        )
        {
            foreach (var recipient in recipients.EnumerateArray())
            {
                ThrowIfRecipientIsNotObject(recipient);

                if (
                    recipient.TryGetProperty(
                        JoseClaimNames.Json.Header,
                        out var recipientHeaderElement
                    )
                )
                    recipientHeader = recipientHeaderElement;
                break;
            }
        }
        else if (root.TryGetProperty(JoseClaimNames.Json.Header, out var flatHeader))
        {
            recipientHeader = flatHeader;
        }

        return MergeHeaders(protectedHeader, sharedUnprotected, recipientHeader);
    }

    private async ValueTask DecodeJsonAsync(
        JsonJoseToken jsonToken,
        SecretKey secretKey,
        IBufferWriter<byte> payloadWriter,
        CancellationToken cancellationToken
    )
    {
        switch (jsonToken.ProtectionType)
        {
            case JoseProtectionTypes.Jwe:
                await DecryptJsonJweAsync(
                        jsonToken.Root,
                        secretKey,
                        payloadWriter,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                break;

            case JoseProtectionTypes.Jws:
                VerifyJsonJws(jsonToken.Root, secretKey, payloadWriter);
                break;

            default:
                throw new JoseException(
                    $"The protection type '{jsonToken.ProtectionType}' is not supported."
                );
        }
    }

    /// <summary>
    /// Verifies a JWS in the JSON serialization over a detached payload with the first of its signatures that the key
    /// verifies. A signature whose verification fails with a <see cref="JoseException"/>, a
    /// <see cref="CryptographicException"/> or an <see cref="ArgumentException"/>, as one that is malformed or whose
    /// algorithm doesn't fit the key does, is skipped for the next one; any other exception ends the verification.
    /// </summary>
    /// <param name="jsonToken">The JWS in the JSON serialization.</param>
    /// <param name="secretKey">The key that verifies one of the JWS's signatures.</param>
    /// <param name="detachedPayload">The payload that the JWS signs and doesn't carry.</param>
    /// <exception cref="InvalidOperationException"><paramref name="jsonToken"/> is not a JWS.</exception>
    /// <exception cref="JoseException">The JWS carries more signatures than
    /// <see cref="JoseSerializerOptions.MaxSignatures"/>, or is malformed, such as when a signature that is not a JSON
    /// object comes before the first signature that the key verifies.</exception>
    /// <exception cref="JoseIntegrityException">None of the JWS's signatures could be verified with the
    /// key.</exception>
    private void VerifyJwsJson(
        JsonJoseToken jsonToken,
        SecretKey secretKey,
        ReadOnlySpan<byte> detachedPayload
    )
    {
        if (jsonToken.ProtectionType != JoseProtectionTypes.Jws)
            throw new InvalidOperationException(
                "Only JWS tokens can be validated with a detached payload."
            );

        List<Exception>? failures = null;
        foreach (var signature in GetJwsSignatures(jsonToken.Root))
        {
            // Outside the try, so a signature that is not a JSON object ends the verification as a malformed JWS
            // instead of counting as a signature that the key doesn't verify.
            ThrowIfSignatureIsNotObject(signature);

            var encodedProtected = ReadEncodedProtectedHeader(signature, out var protectedHeader);
            var unprotectedHeader = signature.TryGetProperty(
                JoseClaimNames.Json.Header,
                out var unprotectedElement
            )
                ? unprotectedElement
                : default;
            var mergedHeader = MergeHeaders(protectedHeader, unprotectedHeader);
            var encodedSignature = GetRequiredJsonString(signature, JoseClaimNames.Json.Signature);

            if (!mergedHeader.TryGetPropertyValue<bool>(JoseClaimNames.Header.B64, out var b64))
                b64 = true;

            using var payloadLease = EncodeJose(b64, detachedPayload, out var encodedPayload);

            try
            {
                VerifyJws(
                    secretKey,
                    mergedHeader,
                    encodedProtected,
                    encodedPayload,
                    encodedSignature
                );
            }
            // A signature that is malformed or that the key doesn't verify is skipped; any other failure, such as an
            // IOException from a signature algorithm, ends the verification, as in the compact path.
            catch (Exception exception)
                when (exception is JoseException or CryptographicException or ArgumentException)
            {
                (failures ??= []).Add(exception);
                continue;
            }

            return;
        }

        var innerException = AsInnerException(failures);
        throw new JoseIntegrityException(
            "None of the JWS signatures could be verified with the provided key.",
            innerException
        );
    }

    /// <summary>
    /// Gets the signatures of a JWS in the JSON serialization, or the JWS itself when it has no <c>signatures</c>
    /// member, refusing a JWS that carries more signatures than the options allow before any of them is read.
    /// </summary>
    /// <param name="root">The JWS in the JSON serialization.</param>
    /// <returns>The signatures, in order.</returns>
    /// <exception cref="JoseException">The <c>signatures</c> member is not an array, or holds more elements than
    /// the options allow.</exception>
    private List<JsonElement> GetJwsSignatures(JsonElement root)
    {
        // Parse counts the signatures too, but a caller can build a JsonJoseToken without it, so each verification
        // counts them again before it reads one (ADR-1694).
        ThrowIfTooManySignatures(root);

        var signatures = new List<JsonElement>();
        if (root.TryGetProperty(JoseClaimNames.Json.Signatures, out var signaturesElement))
        {
            if (signaturesElement.ValueKind != JsonValueKind.Array)
                throw new JoseException("The 'signatures' member must be an array.");

            var signatureElements = signaturesElement.EnumerateArray();
            signatures.AddRange(signatureElements);
        }
        else
        {
            signatures.Add(root);
        }

        return signatures;
    }

    /// <summary>
    /// Refuses an element of a JWS's <c>signatures</c> member that is not a JSON object, before any of its members is
    /// read.
    /// </summary>
    /// <param name="signature">The element of the <c>signatures</c> member to check.</param>
    /// <exception cref="JoseException"><paramref name="signature"/> is not a JSON object.</exception>
    private static void ThrowIfSignatureIsNotObject(JsonElement signature)
    {
        if (signature.ValueKind != JsonValueKind.Object)
            throw new JoseException(
                "Each element of the 'signatures' member must be a JSON object."
            );
    }

    /// <summary>
    /// Refuses a JWS whose <c>signatures</c> member holds more elements than the options allow, before any of them is
    /// read, so one JWS demands at most that many verifications. A <c>signatures</c> member that is not an array is
    /// not counted: the verification refuses it.
    /// </summary>
    /// <param name="root">The JWS in the JSON serialization.</param>
    /// <exception cref="JoseException">The <c>signatures</c> member holds more elements than the
    /// maximum.</exception>
    // See ADR-1694.
    private void ThrowIfTooManySignatures(JsonElement root)
    {
        if (
            root.TryGetProperty(JoseClaimNames.Json.Signatures, out var signatures)
            && signatures.ValueKind == JsonValueKind.Array
            && signatures.GetArrayLength() > JoseSerializerOptions.MaxSignatures
        )
            throw new JoseException("The JWS carries more signatures than the configured maximum.");
    }

    /// <summary>
    /// Refuses a JWE whose <c>recipients</c> member holds more elements than the options allow, before any of them is
    /// read, so one JWE demands at most that many key unwraps. A <c>recipients</c> member that is not an array is not
    /// counted: the decryption refuses it.
    /// </summary>
    /// <param name="root">The JWE in the JSON serialization.</param>
    /// <exception cref="JoseException">The <c>recipients</c> member holds more elements than the
    /// maximum.</exception>
    // See ADR-1694.
    private void ThrowIfTooManyRecipients(JsonElement root)
    {
        if (
            root.TryGetProperty(JoseClaimNames.Json.Recipients, out var recipients)
            && recipients.ValueKind == JsonValueKind.Array
            && recipients.GetArrayLength() > JoseSerializerOptions.MaxRecipients
        )
            throw new JoseException("The JWE carries more recipients than the configured maximum.");
    }

    /// <summary>
    /// Merges the headers of a JWS signature or a JWE recipient in the JSON serialization into one, and refuses a
    /// parameter that two of them name, since their names must be disjoint (RFC 7515 §7.2.1 and RFC 7516 §7.2.1).
    /// </summary>
    /// <param name="sources">The headers, such as the protected header and an unprotected one; one that is not a JSON
    /// object is skipped.</param>
    /// <returns>The merged header.</returns>
    /// <exception cref="JoseException">Two of the headers name the same parameter.</exception>
    private static JsonElement MergeHeaders(params JsonElement[] sources)
    {
        var merged = new JsonObject();

        foreach (var source in sources)
        {
            if (source.ValueKind != JsonValueKind.Object)
                continue;

            // Only the earlier headers are checked, so a name one header repeats is read as in a compact header: the
            // last one wins.
            foreach (var property in source.EnumerateObject())
            {
                if (merged.ContainsKey(property.Name))
                    throw CreateSharedHeaderNameException(property.Name);
            }

            foreach (var property in source.EnumerateObject())
            {
                var rawText = property.Value.GetRawText();
                merged[property.Name] = JsonNode.Parse(rawText);
            }
        }

        return JsonSerializer.SerializeToElement(
            merged,
            MergedHeaderJsonSerializerContext.Default.JsonObject
        );
    }

    private static string GetRequiredJsonString(JsonElement element, string name)
    {
        if (!element.TryGetPropertyValue<string>(name, out var value))
            throw new JoseException(
                $"The JOSE JSON serialization is missing the required '{name}' member."
            );

        return value;
    }

    /// <summary>
    /// Reads the encoded JWS Protected Header of a signature of the JWS JSON serialization, and the header it holds.
    /// </summary>
    /// <param name="signature">A signature of the JWS JSON serialization: the root of a flattened JWS, or an entry of
    /// the <c>signatures</c> array of a general one.</param>
    /// <param name="protectedHeader">The JWS Protected Header the signature holds, or <see langword="default"/> when it
    /// has no <c>protected</c> member.</param>
    /// <returns>The encoded header, or an empty string when the signature has no <c>protected</c> member.</returns>
    // RFC 7515 §7.2.1: a signature whose JWS Protected Header is empty has no 'protected' member, and its JWS Signing
    // Input then starts with an empty encoded header.
    private static string ReadEncodedProtectedHeader(
        JsonElement signature,
        out JsonElement protectedHeader
    )
    {
        if (!signature.TryGetProperty(JoseClaimNames.Json.Protected, out _))
        {
            protectedHeader = default;
            return string.Empty;
        }

        var encodedProtected = GetRequiredJsonString(signature, JoseClaimNames.Json.Protected);
        protectedHeader = DeserializeHeader(encodedProtected);
        return encodedProtected;
    }

    /// <summary>
    /// Verifies a JWS in the JSON serialization with the first of its signatures that the key verifies, and writes its
    /// payload. A signature whose verification fails with a <see cref="JoseException"/>, a
    /// <see cref="CryptographicException"/> or an <see cref="ArgumentException"/>, as one that is malformed or whose
    /// algorithm doesn't fit the key does, is skipped for the next one; any other exception ends the decode.
    /// </summary>
    /// <param name="root">The JWS in the JSON serialization.</param>
    /// <param name="secretKey">The key that verifies one of the JWS's signatures.</param>
    /// <param name="payloadWriter">The destination for the payload.</param>
    /// <exception cref="JoseException">The JWS carries more signatures than
    /// <see cref="JoseSerializerOptions.MaxSignatures"/>, or is malformed, such as when it carries no payload, or
    /// when a signature that is not a JSON object comes before the first signature that the key verifies.</exception>
    /// <exception cref="JoseIntegrityException">None of the JWS's signatures could be verified with the
    /// key.</exception>
    private void VerifyJsonJws(
        JsonElement root,
        SecretKey secretKey,
        IBufferWriter<byte> payloadWriter
    )
    {
        if (!root.TryGetPropertyValue<string>(JoseClaimNames.Json.Payload, out var encodedPayload))
            throw new JoseException(
                "The JWS JSON serialization is missing the 'payload' member; a detached payload must be "
                    + "verified via VerifyJws."
            );

        List<Exception>? failures = null;
        foreach (var signature in GetJwsSignatures(root))
        {
            // Outside the try, so a signature that is not a JSON object ends the decode as a malformed JWS instead
            // of counting as a signature that the key doesn't verify.
            ThrowIfSignatureIsNotObject(signature);

            var encodedProtected = ReadEncodedProtectedHeader(signature, out var protectedHeader);

            var unprotectedHeader = signature.TryGetProperty(
                JoseClaimNames.Json.Header,
                out var unprotectedElement
            )
                ? unprotectedElement
                : default;

            var mergedHeader = MergeHeaders(protectedHeader, unprotectedHeader);

            var encodedSignature = GetRequiredJsonString(signature, JoseClaimNames.Json.Signature);

            try
            {
                VerifyJws(
                    secretKey,
                    mergedHeader,
                    encodedProtected,
                    encodedPayload,
                    encodedSignature
                );
            }
            // A signature that is malformed or that the key doesn't verify is skipped; any other failure, such as an
            // IOException from a signature algorithm, ends the decode, as in the compact path.
            catch (Exception exception)
                when (exception is JoseException or CryptographicException or ArgumentException)
            {
                (failures ??= []).Add(exception);
                continue;
            }

            if (!mergedHeader.TryGetPropertyValue<bool>(JoseClaimNames.Header.B64, out var b64))
                b64 = true;

            if (b64)
                DecodeBase64Url(encodedPayload, payloadWriter);
            else
                SecureEncoding.UTF8.GetBytes(encodedPayload, payloadWriter);

            return;
        }

        var innerException = AsInnerException(failures);
        throw new JoseIntegrityException(
            "None of the JWS signatures could be verified with the provided key.",
            innerException
        );
    }

    /// <summary>
    /// Decrypts a JWE in the JSON serialization with the first of its recipients that the key decrypts, and writes its
    /// payload.
    /// </summary>
    /// <param name="root">The JWE in the JSON serialization.</param>
    /// <param name="secretKey">The key that decrypts the content key of one of the JWE's recipients.</param>
    /// <param name="payloadWriter">The destination for the decrypted payload.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes once the payload is written.</returns>
    /// <exception cref="JoseException">The JWE carries more recipients than
    /// <see cref="JoseSerializerOptions.MaxRecipients"/>, or is malformed, such as when an unprotected header names
    /// <c>zip</c>, or when a recipient that is not a JSON object comes before the first recipient that the key
    /// decrypts.</exception>
    /// <exception cref="JoseEncryptionException">None of the JWE's recipients could be decrypted with the
    /// key.</exception>
    /// <exception cref="JoseDecompressionException">The decrypted payload could not be decompressed.</exception>
    private async ValueTask DecryptJsonJweAsync(
        JsonElement root,
        SecretKey secretKey,
        IBufferWriter<byte> payloadWriter,
        CancellationToken cancellationToken
    )
    {
        var encodedProtected = root.TryGetPropertyValue<string>(
            JoseClaimNames.Json.Protected,
            out var protectedValue
        )
            ? protectedValue
            : string.Empty;

        var protectedHeader =
            encodedProtected.Length > 0 ? DeserializeHeader(encodedProtected) : default;

        var sharedUnprotected = root.TryGetProperty(
            JoseClaimNames.Json.Unprotected,
            out var sharedUnprotectedElement
        )
            ? sharedUnprotectedElement
            : default;

        var encodedIv = GetRequiredJsonString(root, JoseClaimNames.Json.Iv);
        var encodedCiphertext = GetRequiredJsonString(root, JoseClaimNames.Json.Ciphertext);
        var encodedTag = GetRequiredJsonString(root, JoseClaimNames.Json.Tag);

        var encodedAad = root.TryGetPropertyValue<string>(JoseClaimNames.Json.Aad, out var aad)
            ? aad
            : null;

        // Parse counts the recipients too, but a caller can build a JsonJoseToken without it, so the decryption counts
        // them again before it reads one (ADR-1694).
        ThrowIfTooManyRecipients(root);

        var recipients = new List<JsonElement>();
        if (root.TryGetProperty(JoseClaimNames.Json.Recipients, out var recipientsElement))
        {
            if (recipientsElement.ValueKind != JsonValueKind.Array)
                throw new JoseException("The 'recipients' member must be an array.");

            var recipientElements = recipientsElement.EnumerateArray();
            recipients.AddRange(recipientElements);
        }
        else
        {
            recipients.Add(root);
        }

        // 'zip' may occur only in the protected header, which the tag covers (RFC 7516 §4.1.3). A JWE that names it in an
        // unprotected header is refused before any key is used, so no one who changes the token in transit can make a
        // recipient decompress plaintext that its sender never compressed (ADR-1611).
        if (IsZipInUnprotectedHeader(sharedUnprotected, recipients))
            throw new JoseException(
                "The JWE names 'zip' in an unprotected header; 'zip' may occur only in the protected header."
            );

        List<Exception>? failures = null;
        foreach (var recipient in recipients)
        {
            // Outside the try, so a recipient that is not a JSON object ends the decode as a malformed JWE instead of
            // counting as a recipient that the key doesn't decrypt.
            ThrowIfRecipientIsNotObject(recipient);

            var recipientHeader = recipient.TryGetProperty(
                JoseClaimNames.Json.Header,
                out var recipientHeaderElement
            )
                ? recipientHeaderElement
                : default;

            var mergedHeader = MergeHeaders(protectedHeader, sharedUnprotected, recipientHeader);

            var encodedEncryptedKey = recipient.TryGetPropertyValue<string>(
                JoseClaimNames.Json.EncryptedKey,
                out var encryptedKey
            )
                ? encryptedKey
                : string.Empty;

            try
            {
                await DecryptJsonJweRecipientAsync(
                        secretKey,
                        mergedHeader,
                        encodedProtected,
                        encodedAad,
                        encodedEncryptedKey,
                        encodedIv,
                        encodedCiphertext,
                        encodedTag,
                        payloadWriter,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            // a recipient the key does not decrypt is skipped and any other failure (transport, IOException, cancellation) ends the decode, as in the compact path
            // a payload that fails to decompress was decrypted and authenticated, and every recipient shares it, so it ends the decode too
            catch (Exception exception)
                when ((exception is not JoseDecompressionException)
                    && (exception is JoseException or CryptographicException or ArgumentException)
                )
            {
                (failures ??= []).Add(exception);
                continue;
            }

            return;
        }

        var innerException = AsInnerException(failures);
        throw new JoseEncryptionException(
            "None of the JWE recipients could be decrypted with the provided key.",
            innerException
        );
    }

    /// <summary>
    /// Refuses an element of a JWE's <c>recipients</c> member that is not a JSON object, before any of its members is
    /// read.
    /// </summary>
    /// <param name="recipient">The element of the <c>recipients</c> member to check.</param>
    /// <exception cref="JoseException"><paramref name="recipient"/> is not a JSON object.</exception>
    private static void ThrowIfRecipientIsNotObject(JsonElement recipient)
    {
        if (recipient.ValueKind != JsonValueKind.Object)
            throw new JoseException(
                "Each element of the 'recipients' member must be a JSON object."
            );
    }

    /// <summary>
    /// Determines whether the shared unprotected header, or the unprotected header of any recipient, of a JWE in the
    /// JSON serialization names the <c>zip</c> header parameter, which may occur only in the protected header.
    /// </summary>
    /// <param name="sharedUnprotected">The JWE's shared unprotected header, or the default element when the JWE has
    /// none.</param>
    /// <param name="recipients">The JWE's recipients, or the JWE itself when it has no <c>recipients</c> member; an
    /// element that is not a JSON object is skipped.</param>
    /// <returns><see langword="true"/> if an unprotected header names <c>zip</c>, which makes the JWE malformed;
    /// otherwise, <see langword="false"/>.</returns>
    private static bool IsZipInUnprotectedHeader(
        JsonElement sharedUnprotected,
        List<JsonElement> recipients
    )
    {
        if (HasZip(sharedUnprotected))
            return true;

        foreach (var recipient in recipients)
        {
            if (
                recipient.ValueKind == JsonValueKind.Object
                && recipient.TryGetProperty(JoseClaimNames.Json.Header, out var recipientHeader)
                && HasZip(recipientHeader)
            )
                return true;
        }

        return false;
    }

    /// <summary>
    /// Determines whether a header names the <c>zip</c> header parameter; a member that is not a JSON object is no
    /// header, as when headers are merged.
    /// </summary>
    /// <param name="header">The header to inspect, or the default element when the JWE has no such header.</param>
    /// <returns><see langword="true"/> if <paramref name="header"/> is a JSON object with a <c>zip</c> member;
    /// otherwise, <see langword="false"/>.</returns>
    private static bool HasZip(JsonElement header) =>
        header.ValueKind == JsonValueKind.Object
        && header.TryGetProperty(JoseClaimNames.Header.Zip, out _);

    private static Exception AsInnerException(List<Exception>? failures) =>
        failures switch
        {
            null or { Count: 0 } => new JoseException("No candidates were available."),
            { Count: 1 } => failures[0],
            _ => new AggregateException(failures),
        };

    private async ValueTask DecryptJsonJweRecipientAsync(
        SecretKey secretKey,
        JsonElement header,
        string encodedProtected,
        string? encodedAad,
        string encodedEncryptedKey,
        string encodedIv,
        string encodedCiphertext,
        string encodedTag,
        IBufferWriter<byte> payloadWriter,
        CancellationToken cancellationToken
    )
    {
        if (
            !header.TryGetPropertyValue<string>(
                JoseClaimNames.Header.Alg,
                out var keyManagementAlgorithmName
            )
        )
            throw new JoseException("The JWE header is missing the 'alg' field.");

        if (
            !header.TryGetPropertyValue<string>(
                JoseClaimNames.Header.Enc,
                out var authenticatedEncryptionAlgorithmName
            )
        )
            throw new JoseException("The JWE header is missing the 'enc' field.");

        var keyManagementAlgorithm = GetKeyManagementAlgorithm(keyManagementAlgorithmName);
        var authenticatedEncryptionAlgorithm = GetAuthenticatedEncryptionAlgorithm(
            authenticatedEncryptionAlgorithmName
        );

        // Every binary segment is decoded before the unwrap, so a malformed token never reaches a key management
        // service.
        using var encryptedKeyLease = DecodeBase64UrlToMemory(
            encodedEncryptedKey,
            isSensitive: true,
            out var encryptedKeyBytes
        );
        using var ivLease = DecodeBase64UrlToMemory(encodedIv, isSensitive: false, out var ivBytes);
        using var cipherTextLease = DecodeBase64UrlToMemory(
            encodedCiphertext,
            isSensitive: false,
            out var cipherTextBytes
        );
        using var tagLease = DecodeBase64UrlToMemory(
            encodedTag,
            isSensitive: false,
            out var tagBytes
        );

        var cekSizeBytes = authenticatedEncryptionAlgorithm.ContentKeySizeBytes;
        using var contentKeyLease = BufferFactory.Rent(
            cekSizeBytes,
            isSensitive: true,
            out Memory<byte> contentKey
        );

        await UnwrapContentKeyOrSubstituteAsync(
                keyManagementAlgorithm,
                secretKey,
                header,
                encryptedKeyBytes,
                contentKey,
                cancellationToken
            )
            .ConfigureAwait(false);

        DecryptJsonJweContent(
            encodedProtected,
            encodedAad,
            header,
            authenticatedEncryptionAlgorithm,
            contentKey.Span,
            ivBytes.Span,
            cipherTextBytes.Span,
            tagBytes.Span,
            payloadWriter
        );
    }

    private void DecryptJsonJweContent(
        ReadOnlySpan<char> encodedProtected,
        string? encodedAad,
        JsonElement header,
        AuthenticatedEncryptionAlgorithm authenticatedEncryptionAlgorithm,
        ReadOnlySpan<byte> contentKey,
        ReadOnlySpan<byte> ivBytes,
        ReadOnlySpan<byte> cipherTextBytes,
        ReadOnlySpan<byte> tagBytes,
        IBufferWriter<byte> payloadWriter
    )
    {
        using var associatedDataLease = BuildJsonJweAssociatedData(
            encodedProtected,
            encodedAad,
            out var associatedDataBytes
        );

        var plainTextSizeBytes = authenticatedEncryptionAlgorithm.GetMaxPlainTextSizeBytes(
            cipherTextBytes.Length
        );
        using var plainTextLease = BufferFactory.Rent(
            plainTextSizeBytes,
            isSensitive: true,
            out Span<byte> plainTextBytes
        );

        var decryptBytesWritten = DecryptContentOrThrow(
            authenticatedEncryptionAlgorithm,
            contentKey,
            ivBytes,
            cipherTextBytes,
            associatedDataBytes,
            tagBytes,
            plainTextBytes
        );

        if (decryptBytesWritten < plainTextSizeBytes)
            plainTextBytes = plainTextBytes[..decryptBytesWritten];

        if (
            header.TryGetPropertyValue<string>(
                JoseClaimNames.Header.Zip,
                out var compressionAlgorithmName
            )
        )
        {
            var compressionAlgorithm = GetCompressionAlgorithm(compressionAlgorithmName);
            DecompressPlainText(compressionAlgorithm, plainTextBytes, payloadWriter);
        }
        else
        {
            payloadWriter.Write(plainTextBytes);
        }
    }

    private static IDisposable BuildJsonJweAssociatedData(
        ReadOnlySpan<char> encodedProtected,
        string? encodedAad,
        out ReadOnlySpan<byte> associatedData
    )
    {
        if (encodedAad is null)
            return Encode(SecureEncoding.ASCII, encodedProtected, out associatedData);

        var combined = string.Concat(encodedProtected, ".", encodedAad);
        var combinedSpan = combined.AsSpan();
        return Encode(SecureEncoding.ASCII, combinedSpan, out associatedData);
    }
}
