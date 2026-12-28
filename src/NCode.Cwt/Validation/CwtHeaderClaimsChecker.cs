// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;

namespace NCode.Cwt.Validation;

/// <summary>
/// Checks the <c>CWT Claims</c> header parameter (RFC 9597 §2) of each layer of a verified CWT against its claims set.
/// </summary>
// See ADR-1731 decision 3.
internal static class CwtHeaderClaimsChecker
{
    /// <summary>
    /// Checks each layer the validator read, the signer and recipient layers included: a <c>CWT Claims</c> parameter must be protected, and each of its claims must
    /// be in the claims set with the same encoded value.
    /// </summary>
    /// <param name="serializer">The serializer that decodes the parameter's map.</param>
    /// <param name="claimMap">The claims set of the token.</param>
    /// <param name="verified">The signed or authenticated layer.</param>
    /// <param name="decryption">The encryption layer, or <see langword="null"/> when the token is not encrypted.</param>
    /// <returns>The result that refuses the token, or <see langword="null"/> when its header claims are accepted.</returns>
    public static CwtValidationResult? Check(
        ICoseSerializer serializer,
        IReadOnlyDictionary<CoseLabel, CoseValue> claimMap,
        CoseVerifiedMessage verified,
        CoseVerifiedMessage? decryption
    )
    {
        var failure = CheckLayer(
            serializer,
            claimMap,
            verified.ProtectedHeaders,
            verified.UnprotectedHeaders
        );
        failure ??= CheckLayer(serializer, claimMap, verified.Signature);
        failure ??= CheckLayer(serializer, claimMap, verified.Recipient);
        if (failure is not null || decryption is null)
            return failure;

        failure = CheckLayer(
            serializer,
            claimMap,
            decryption.ProtectedHeaders,
            decryption.UnprotectedHeaders
        );
        return failure ?? CheckLayer(serializer, claimMap, decryption.Recipient);
    }

    /// <summary>
    /// Checks the header buckets of a signer or recipient layer, when the verified message has one.
    /// </summary>
    /// <param name="serializer">The serializer that decodes the parameter's map.</param>
    /// <param name="claimMap">The claims set of the token.</param>
    /// <param name="layer">The headers of the layer, or <see langword="null"/> when there is none.</param>
    /// <returns>The result that refuses the token, or <see langword="null"/> when the layer is accepted.</returns>
    private static CwtValidationResult? CheckLayer(
        ICoseSerializer serializer,
        IReadOnlyDictionary<CoseLabel, CoseValue> claimMap,
        CoseLayerHeaders? layer
    ) =>
        layer is null
            ? null
            : CheckLayer(serializer, claimMap, layer.ProtectedHeaders, layer.UnprotectedHeaders);

    /// <summary>
    /// Checks the header buckets of one layer.
    /// </summary>
    /// <param name="serializer">The serializer that decodes the parameter's map.</param>
    /// <param name="claimMap">The claims set of the token.</param>
    /// <param name="protectedHeaders">The protected bucket of the layer.</param>
    /// <param name="unprotectedHeaders">The unprotected bucket of the layer.</param>
    /// <returns>The result that refuses the token, or <see langword="null"/> when the layer is accepted.</returns>
    private static CwtValidationResult? CheckLayer(
        ICoseSerializer serializer,
        IReadOnlyDictionary<CoseLabel, CoseValue> claimMap,
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders
    )
    {
        if (unprotectedHeaders.ContainsKey(CoseHeaderLabels.CwtClaims))
            return Fail("The token carries the CWT Claims header parameter unprotected.");

        if (!protectedHeaders.TryGetValue(CoseHeaderLabels.CwtClaims, out var parameter))
            return null;

        IReadOnlyDictionary<CoseLabel, CoseValue> headerClaims;
        try
        {
            headerClaims = serializer.DecodeMap(parameter.EncodedValue);
        }
        catch (CoseException)
        {
            return Fail("The CWT Claims header parameter is not a valid map of claims.");
        }

        foreach (var (label, headerValue) in headerClaims)
        {
            if (
                !claimMap.TryGetValue(label, out var claimValue)
                || !headerValue.EncodedValue.Span.SequenceEqual(claimValue.EncodedValue.Span)
            )
                return Fail(
                    "A claim of the CWT Claims header parameter is not in the claims set with the same value."
                );
        }

        return null;
    }

    /// <summary>
    /// Creates the result that refuses a token for its header claims.
    /// </summary>
    /// <param name="reason">The reason the token is refused.</param>
    /// <returns>The failed result.</returns>
    private static CwtValidationResult Fail(string reason) =>
        CwtValidationResult.Fail(CwtValidationFailureCodes.InvalidHeaderClaims, reason);
}
