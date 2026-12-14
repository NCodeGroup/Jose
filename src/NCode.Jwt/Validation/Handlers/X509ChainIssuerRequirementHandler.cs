// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="X509ChainIssuerRequirement"/> by asserting that the token's <c>iss</c> claim, when present, is a
/// URI Subject Alternative Name of the <c>x5c</c> end-entity certificate whose key verified the token, as the
/// <see cref="X509ChainIssuer"/> in the validation's property bag records it.
/// </summary>
// See ADR-1652 decision 4 and ADR-1664.
internal class X509ChainIssuerRequirementHandler : JwtValidationHandler<X509ChainIssuerRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        X509ChainIssuerRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        // A key that no x5c resolution recorded has no certificate to bind 'iss' to, so the requirement fails closed
        // rather than skip the binding. See ADR-1664 decision 2.
        if (
            !context.PropertyBag.TryGetValue(X509ChainIssuer.PropertyKey, out var issuer)
            || issuer is null
        )
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidCertificate,
                "The key resolution recorded no 'x5c' end-entity certificate to bind the 'iss' claim to."
            );
            return ValueTask.CompletedTask;
        }

        if (!IsBound(context.DecodedJwt.Payload, issuer))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidIssuer,
                "The 'iss' claim is not a URI Subject Alternative Name of the 'x5c' certificate."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Determines whether the token's <c>iss</c> claim is bound to the certificate whose key verified it.
    /// </summary>
    /// <param name="payload">The token's claims set.</param>
    /// <param name="issuer">The names of the <c>x5c</c> end-entity certificate.</param>
    /// <returns><see langword="true"/> when the payload has no <c>iss</c> claim, or it is a string that equals one of
    /// the certificate's URI names ordinally; otherwise, <see langword="false"/>.</returns>
    private static bool IsBound(JsonElement payload, X509ChainIssuer issuer)
    {
        // Under the x5c mechanism the issuer is the certificate's subject, and an 'iss' claim is bound to it by a URI
        // Subject Alternative Name. See ADR-1652 decision 4.
        if (!payload.TryGetProperty(JoseClaimNames.Payload.Iss, out var claim))
            return true;

        if (claim.ValueKind != JsonValueKind.String)
            return false;

        var value = claim.GetString();
        return value is not null && issuer.UriNames.Contains(value, StringComparer.Ordinal);
    }
}
