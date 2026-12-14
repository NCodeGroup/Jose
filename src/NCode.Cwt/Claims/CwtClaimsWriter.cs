// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Keys;
using NCode.Cwt.Issuance;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.Claims;

/// <summary>
/// Builds the claims set of a CBOR Web Token (CWT) to issue.
/// </summary>
// See ADR-1410; the status claim follows draft-ietf-oauth-status-list-21 §6.3.
internal static class CwtClaimsWriter
{
    /// <summary>
    /// Builds the claims from the issuance parameters. Every NumericDate is written as whole seconds.
    /// </summary>
    /// <exception cref="ArgumentException">A claim is invalid.</exception>
    public static Dictionary<CoseLabel, CoseValue> Build(
        CwtIssuanceParameters parameters,
        DateTimeOffset now,
        ICoseSerializer serializer,
        ICoseKeyConverter keyConverter
    )
    {
        var claims = new Dictionary<CoseLabel, CoseValue>();
        if (parameters.Issuer is { } issuer)
            claims[CwtClaimKeys.Issuer] = CoseValue.FromTextString(issuer);

        if (parameters.Subject is { } subject)
            claims[CwtClaimKeys.Subject] = CoseValue.FromTextString(subject);

        if (parameters.Audiences.Count == 1)
            claims[CwtClaimKeys.Audience] = CoseValue.FromTextString(parameters.Audiences[0]);
        else if (parameters.Audiences.Count > 1)
            claims[CwtClaimKeys.Audience] = CoseValue.FromTextStrings(parameters.Audiences);

        if (parameters.ExpiresAt is { } expiresAt)
        {
            var expirationSeconds = expiresAt.ToUnixTimeSeconds();
            claims[CwtClaimKeys.ExpirationTime] = CoseValue.FromInt64(expirationSeconds);
        }

        if (parameters.NotBefore is { } notBefore)
        {
            var notBeforeSeconds = notBefore.ToUnixTimeSeconds();
            claims[CwtClaimKeys.NotBefore] = CoseValue.FromInt64(notBeforeSeconds);
        }

        var issuedAtSeconds = (parameters.IssuedAt ?? now).ToUnixTimeSeconds();
        claims[CwtClaimKeys.IssuedAt] = CoseValue.FromInt64(issuedAtSeconds);

        if (parameters.CwtId is { } id)
            claims[CwtClaimKeys.CwtId] = CoseValue.FromByteString(id.Span);

        if (parameters.ConfirmationKey is { } confirmationKey)
        {
            var encodedKey = keyConverter.WritePublicKey(confirmationKey);
            var confirmation = new Dictionary<CoseLabel, CoseValue>
            {
                [CwtConfirmationKeys.CoseKey] = CoseValue.FromEncodedValue(encodedKey),
            };
            var encodedConfirmation = serializer.EncodeMap(confirmation);
            claims[CwtClaimKeys.Confirmation] = CoseValue.FromEncodedValue(encodedConfirmation);
        }

        if (parameters.StatusListReference is { } reference)
        {
            if (parameters.AdditionalClaims.ContainsKey(CwtClaimKeys.Status))
            {
                throw new ArgumentException(
                    "The status claim is set from StatusListReference or from AdditionalClaims, not both.",
                    nameof(parameters)
                );
            }

            claims[CwtClaimKeys.Status] = CreateStatusClaim(reference, serializer);
        }

        foreach (var (label, value) in parameters.AdditionalClaims)
            claims[label] = value;

        return claims;
    }

    /// <summary>
    /// Creates the value of the <c>status</c> claim for a reference to a status list.
    /// </summary>
    /// <param name="reference">The reference to the token's status in a Token Status List.</param>
    /// <param name="serializer">The serializer that encodes the maps.</param>
    /// <returns>The claim's value: a map whose <c>status_list</c> holds the <c>idx</c> and the <c>uri</c>.</returns>
    private static CoseValue CreateStatusClaim(
        StatusListReference reference,
        ICoseSerializer serializer
    )
    {
        var statusList = new Dictionary<CoseLabel, CoseValue>
        {
            [StatusListMemberNames.Idx] = CoseValue.FromInt64(reference.Index),
            [StatusListMemberNames.Uri] = CoseValue.FromTextString(reference.Uri),
        };
        var encodedStatusList = serializer.EncodeMap(statusList);
        var status = new Dictionary<CoseLabel, CoseValue>
        {
            [StatusListMemberNames.StatusList] = CoseValue.FromEncodedValue(encodedStatusList),
        };
        var encodedStatus = serializer.EncodeMap(status);
        return CoseValue.FromEncodedValue(encodedStatus);
    }
}
