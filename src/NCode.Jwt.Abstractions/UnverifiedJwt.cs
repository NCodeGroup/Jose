// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Unicode;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Json;

namespace NCode.Jwt;

/// <summary>
/// Reads the header parameters and claims of a compact JWT without verifying it, to find the keys or the validator that
/// verify it. A value these members read is untrusted until the token's signature is verified.
/// </summary>
[PublicAPI]
public static class UnverifiedJwt
{
    /// <summary>The number of parts of a compact JWS.</summary>
    private const int JwsSegmentCount = 3;

    /// <summary>The number of parts of a compact JWE.</summary>
    private const int JweSegmentCount = 5;

    /// <summary>The index of the protected header part.</summary>
    private const int HeaderSegment = 0;

    /// <summary>The index of the payload part of a compact JWS.</summary>
    private const int PayloadSegment = 1;

    /// <summary>
    /// Reads the <c>iss</c> claim of a compact JWT without verifying it. The value is untrusted until the token's
    /// signature is verified.
    /// </summary>
    /// <param name="compactJwt">The compact JWT, which has exactly three parts separated by periods.</param>
    /// <param name="issuer">The <c>iss</c> claim when the method returns <c>true</c>; otherwise
    /// <see langword="null"/>.</param>
    /// <returns><c>true</c> when the payload is a JSON object with a non-empty string <c>iss</c>.</returns>
    public static bool TryReadIssuer(string? compactJwt, [NotNullWhen(true)] out string? issuer) =>
        TryReadClaim(compactJwt, JoseClaimNames.Payload.Iss, out issuer);

    /// <summary>
    /// Reads the <c>sub</c> claim of a compact JWT without verifying it. The value is untrusted until the token's
    /// signature is verified.
    /// </summary>
    /// <param name="compactJwt">The compact JWT, which has exactly three parts separated by periods.</param>
    /// <param name="subject">The <c>sub</c> claim when the method returns <c>true</c>; otherwise
    /// <see langword="null"/>.</param>
    /// <returns><c>true</c> when the payload is a JSON object with a non-empty string <c>sub</c>.</returns>
    public static bool TryReadSubject(
        string? compactJwt,
        [NotNullWhen(true)] out string? subject
    ) => TryReadClaim(compactJwt, JoseClaimNames.Payload.Sub, out subject);

    /// <summary>
    /// Reads a named string claim of a compact JWT without verifying it. The value is untrusted until the token's
    /// signature is verified.
    /// </summary>
    /// <param name="compactJwt">The compact JWT, which has exactly three parts separated by periods.</param>
    /// <param name="claimName">The name of the claim to read.</param>
    /// <param name="value">The claim when the method returns <c>true</c>; otherwise <see langword="null"/>.</param>
    /// <returns><c>true</c> when the payload is a JSON object with a non-empty string claim of that name.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="claimName"/> is <c>null</c>.</exception>
    public static bool TryReadClaim(
        string? compactJwt,
        string claimName,
        [NotNullWhen(true)] out string? value
    )
    {
        ArgumentNullException.ThrowIfNull(claimName);
        return TryReadStringMember(
            compactJwt,
            PayloadSegment,
            allowJwe: false,
            claimName,
            out value
        );
    }

    /// <summary>
    /// Reads the <c>kid</c> header of a compact JWS or JWE without verifying or decrypting it. The value is untrusted
    /// until the token's signature is verified.
    /// </summary>
    /// <param name="compactJwt">The compact JWT, which has three parts separated by periods, or five for a
    /// JWE.</param>
    /// <param name="keyId">The <c>kid</c> header when the method returns <c>true</c>; otherwise
    /// <see langword="null"/>.</param>
    /// <returns><c>true</c> when the header is a JSON object with a non-empty string <c>kid</c>.</returns>
    /// <remarks>
    /// A compact JWE with five parts has no payload to read and is decrypted, not verified, so a caller that must tell
    /// a JWS from a JWE counts the parts itself.
    /// </remarks>
    public static bool TryReadKeyId(string? compactJwt, [NotNullWhen(true)] out string? keyId) =>
        TryReadHeaderParameter(compactJwt, JoseClaimNames.Header.Kid, out keyId);

    /// <summary>
    /// Reads the <c>alg</c> header of a compact JWS or JWE without verifying or decrypting it. The value is untrusted
    /// until the token's signature is verified.
    /// </summary>
    /// <param name="compactJwt">The compact JWT, which has three parts separated by periods, or five for a
    /// JWE.</param>
    /// <param name="algorithm">The <c>alg</c> header when the method returns <c>true</c>; otherwise
    /// <see langword="null"/>.</param>
    /// <returns><c>true</c> when the header is a JSON object with a non-empty string <c>alg</c>.</returns>
    public static bool TryReadAlgorithm(
        string? compactJwt,
        [NotNullWhen(true)] out string? algorithm
    ) => TryReadHeaderParameter(compactJwt, JoseClaimNames.Header.Alg, out algorithm);

    /// <summary>
    /// Reads a named string header parameter of a compact JWS or JWE without verifying or decrypting it. The value is
    /// untrusted until the token's signature is verified.
    /// </summary>
    /// <param name="compactJwt">The compact JWT, which has three parts separated by periods, or five for a
    /// JWE.</param>
    /// <param name="parameterName">The name of the header parameter to read.</param>
    /// <param name="value">The header parameter when the method returns <c>true</c>; otherwise
    /// <see langword="null"/>.</param>
    /// <returns><c>true</c> when the header is a JSON object with a non-empty string parameter of that name.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="parameterName"/> is <c>null</c>.</exception>
    public static bool TryReadHeaderParameter(
        string? compactJwt,
        string parameterName,
        [NotNullWhen(true)] out string? value
    )
    {
        ArgumentNullException.ThrowIfNull(parameterName);
        return TryReadStringMember(
            compactJwt,
            HeaderSegment,
            allowJwe: true,
            parameterName,
            out value
        );
    }

    /// <summary>
    /// Reads a non-empty string member of the JSON object that one segment of a compact JWT encodes.
    /// </summary>
    /// <param name="compactJwt">The compact JWT, which has three parts separated by periods, or five for a JWE when
    /// <paramref name="allowJwe"/> is <c>true</c>.</param>
    /// <param name="segmentIndex">The zero-based index of the header or payload segment.</param>
    /// <param name="allowJwe">Whether a compact JWE's five segments are accepted.</param>
    /// <param name="memberName">The name of the member to read.</param>
    /// <param name="value">The member when the method returns <c>true</c>; otherwise <see langword="null"/>.</param>
    /// <returns><c>true</c> when the segment is a JSON object with a non-empty string member of that name.</returns>
    private static bool TryReadStringMember(
        string? compactJwt,
        int segmentIndex,
        bool allowJwe,
        string memberName,
        [NotNullWhen(true)] out string? value
    )
    {
        value = null;
        if (string.IsNullOrEmpty(compactJwt))
            return false;

        // One spare slot: extra segments would otherwise fold into the last range and pass.
        var span = compactJwt.AsSpan();
        Span<Range> ranges = stackalloc Range[JweSegmentCount + 1];
        var segmentCount = span.Split(ranges, '.');
        if (segmentCount != JwsSegmentCount && !(allowJwe && segmentCount == JweSegmentCount))
            return false;

        try
        {
            var segment = span[ranges[segmentIndex]];
            using var lease = BinaryTextEncoding.RentDecoded(
                segment,
                BinaryTextFormat.Base64UrlStrict,
                isSensitive: false,
                out Span<byte> bytes
            );
            // System.Text.Json checks a string's UTF-8 and its escapes only when the string is read, so a segment
            // that is not valid UTF-8, or that escapes an unpaired surrogate, is refused before it is parsed.
            if (!Utf8.IsValid(bytes) || JsonElements.HasUnpairedSurrogateEscape(bytes))
                return false;

            var json = JsonElement.Parse(bytes);
            if (
                json.ValueKind == JsonValueKind.Object
                && json.TryGetProperty(memberName, out var element)
                && element.ValueKind == JsonValueKind.String
                && element.GetString() is { Length: > 0 } text
            )
            {
                value = text;
                return true;
            }
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            return false;
        }

        return false;
    }
}
