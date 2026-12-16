// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Recognizes the exceptions of the findings that issues of their own track. Every target lets them pass, so a
/// scheduled run stays green while it looks for new findings, and the fix of each deletes its member here.
/// </summary>
// See ADR-1692 decision 3.
internal static class KnownFindings
{
    /// <summary>
    /// Gets whether the exception is one of the known findings.
    /// </summary>
    /// <param name="exception">The exception a target's read threw.</param>
    /// <returns><see langword="true"/> for a known finding; otherwise, <see langword="false"/>.</returns>
    public static bool Matches(Exception exception) =>
        IsJsonException(exception)
        || IsInvalidUtf8String(exception)
        || IsWrongJsonKind(exception)
        || IsKeyOfAnotherType(exception)
        || IsIndexOutOfRange(exception);

    /// <summary>
    /// Gets whether the exception is a <see cref="JsonException"/>, which <c>IJoseSerializer.Parse</c>,
    /// <c>JsonWebKey.Parse</c> and <c>JsonWebKeySet.Parse</c> throw for text that is not JSON.
    /// </summary>
    /// <param name="exception">The exception a target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse text that is not JSON with each parser's documented exception" tracks it.
    private static bool IsJsonException(Exception exception) => exception is JsonException;

    /// <summary>
    /// Gets whether the exception is an <see cref="InvalidOperationException"/> from a
    /// <see cref="DecoderFallbackException"/>, which <c>IDPoPProofService.TryValidateProof</c>,
    /// <c>ISdJwtHolder.Parse</c>, <c>ISdJwtVerifier.VerifyAsync</c> and
    /// <c>JwtValidationResult.GetClaimsIdentityAsync</c> throw for a JSON string of invalid UTF-8.
    /// </summary>
    /// <param name="exception">The exception a target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse a JSON string that holds invalid UTF-8 where a token, a proof or a disclosure is read"
    // tracks it.
    private static bool IsInvalidUtf8String(Exception exception) =>
        exception is InvalidOperationException { InnerException: DecoderFallbackException };

    /// <summary>
    /// Gets whether the exception is System.Text.Json's <see cref="InvalidOperationException"/> for a JSON value of
    /// the wrong kind, which <c>ISdJwtHolder.ResolveDisclosures</c> throws for a header that is not a JSON object.
    /// </summary>
    /// <param name="exception">The exception a target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse an SD-JWT whose header or payload is not a JSON object with an SdJwtException" tracks it.
    private static bool IsWrongJsonKind(Exception exception) =>
        exception is InvalidOperationException { InnerException: null }
        && exception.TargetSite?.DeclaringType?.Assembly == typeof(JsonElement).Assembly;

    /// <summary>
    /// Gets whether the exception is an <see cref="ArgumentException"/> for the <c>secretKey</c> parameter, which
    /// <c>IJoseSerializer.DecodeAsync</c> throws for a message whose algorithm doesn't suit the caller's key.
    /// </summary>
    /// <param name="exception">The exception a target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse a JOSE message whose algorithm doesn't suit the caller's key with a JoseException" tracks
    // it.
    private static bool IsKeyOfAnotherType(Exception exception) =>
        exception is ArgumentException { ParamName: "secretKey" };

    /// <summary>
    /// Gets whether the exception is an <see cref="IndexOutOfRangeException"/>, which
    /// <c>IJsonWebKeyProjection.ReadPublicKey</c>, the discovery key set reader and
    /// <c>IDPoPProofService.TryValidateProof</c> throw on Linux for an RSA JWK whose <c>n</c> or <c>e</c> is empty.
    /// </summary>
    /// <param name="exception">The exception a target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse an RSA JWK that .NET can't import with an ArgumentException" tracks it.
    private static bool IsIndexOutOfRange(Exception exception) =>
        exception is IndexOutOfRangeException;
}
