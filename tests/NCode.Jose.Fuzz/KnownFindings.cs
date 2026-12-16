// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Recognizes the exceptions of the findings that issues of their own track, each in the targets whose runs showed it.
/// Only those targets let a finding pass, so a scheduled run stays green while it looks for new findings, the same
/// exception in another target still fails its run, and the fix of each finding deletes its member here.
/// </summary>
// See ADR-1692 decision 3.
internal static class KnownFindings
{
    /// <summary>
    /// Gets whether the exception is a known finding of the target.
    /// </summary>
    /// <param name="target">The name of the target whose read threw the exception.</param>
    /// <param name="exception">The exception the target's read threw.</param>
    /// <returns><see langword="true"/> for a known finding of the target; otherwise, <see langword="false"/>.</returns>
    public static bool Matches(string target, Exception exception) =>
        IsLoneSurrogate(target, exception)
        || IsKeyOfAnotherType(target, exception)
        || IsIndexOutOfRange(target, exception);

    /// <summary>
    /// Gets whether the <c>sd-jwt</c> target threw System.Text.Json's <see cref="InvalidOperationException"/> for a
    /// JSON string that escapes a lone surrogate, such as <c>"\ud800"</c>, which <c>ISdJwtHolder.Parse</c> throws for
    /// such a string in a disclosure and <c>ISdJwtHolder.ResolveDisclosures</c> throws for one in the issuer-signed
    /// JWT's payload.
    /// </summary>
    /// <param name="target">The name of the target whose read threw the exception.</param>
    /// <param name="exception">The exception the target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse an escaped lone surrogate in a JSON string a token reads" tracks it.
    private static bool IsLoneSurrogate(string target, Exception exception) =>
        target is SdJwtTarget.Name
        && exception is InvalidOperationException { InnerException: null }
        && exception.TargetSite?.DeclaringType?.Assembly == typeof(JsonElement).Assembly
        && exception.TargetSite.Name
            is "ThrowInvalidOperationException_ReadIncompleteUTF16"
                or "ThrowInvalidOperationException_ReadInvalidUTF16";

    /// <summary>
    /// Gets whether the <c>jose</c> target threw an <see cref="ArgumentException"/> for the <c>secretKey</c>
    /// parameter, which <c>IJoseSerializer.DecodeAsync</c> throws for a message whose algorithm doesn't suit the
    /// caller's key.
    /// </summary>
    /// <param name="target">The name of the target whose read threw the exception.</param>
    /// <param name="exception">The exception the target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse a JOSE message whose algorithm doesn't suit the caller's key with a JoseException" tracks
    // it.
    private static bool IsKeyOfAnotherType(string target, Exception exception) =>
        target is JoseTarget.Name && exception is ArgumentException { ParamName: "secretKey" };

    /// <summary>
    /// Gets whether the <c>dpop</c> or <c>jwk</c> target threw an <see cref="IndexOutOfRangeException"/>, which
    /// <c>IJsonWebKeyProjection.ReadPublicKey</c>, the discovery key set reader and
    /// <c>IDPoPProofService.ValidateProof</c> throw on Linux for an RSA JWK whose <c>n</c> or <c>e</c> is empty.
    /// </summary>
    /// <param name="target">The name of the target whose read threw the exception.</param>
    /// <param name="exception">The exception the target's read threw.</param>
    /// <returns><see langword="true"/> for the finding; otherwise, <see langword="false"/>.</returns>
    // The follow-up "Refuse an RSA JWK that .NET can't import with an ArgumentException" tracks it.
    private static bool IsIndexOutOfRange(string target, Exception exception) =>
        target is DPoPTarget.Name or JwkTarget.Name && exception is IndexOutOfRangeException;
}
