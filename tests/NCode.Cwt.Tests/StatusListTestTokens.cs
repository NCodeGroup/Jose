// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.StatusLists;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests;

/// <summary>
/// Builds the tokens and parameters that the CWT status check tests share: a status list token, the parameters that
/// read it and a <c>status</c> claim that names it.
/// </summary>
internal static class StatusListTestTokens
{
    /// <summary>
    /// The issuer of the status list token.
    /// </summary>
    public const string ListIssuer = "https://issuer.example";

    /// <summary>
    /// The URI of the status list token.
    /// </summary>
    public const string ListUri = "https://issuer.example/statuslists/1";

    /// <summary>
    /// Builds a <c>status</c> claim: a map whose <c>status_list</c> holds an <c>idx</c> and a <c>uri</c>.
    /// </summary>
    /// <param name="index">The index of the token's status in its list.</param>
    /// <param name="uri">The URI of the status list token.</param>
    /// <returns>The claim's value.</returns>
    public static CoseValue StatusClaim(long index, string uri)
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartMap(1);
        writer.WriteTextString(StatusListMemberNames.StatusList);
        writer.WriteStartMap(2);
        writer.WriteTextString(StatusListMemberNames.Idx);
        writer.WriteInt64(index);
        writer.WriteTextString(StatusListMemberNames.Uri);
        writer.WriteTextString(uri);
        writer.WriteEndMap();
        writer.WriteEndMap();
        return CoseValue.FromEncodedValue(writer.Encode());
    }

    /// <summary>
    /// Creates the validation parameters that read the status list token <see cref="IssueListAsync"/> issues.
    /// </summary>
    /// <param name="host">The test host whose public key verifies the token.</param>
    /// <returns>The parameters.</returns>
    public static CwtValidationParameters ListParameters(CwtTestHost host) =>
        ListParameters([host.EcPublicKey()]);

    /// <summary>
    /// Creates the validation parameters of a status list token from <see cref="ListIssuer"/> that the given keys
    /// verify.
    /// </summary>
    /// <param name="validationKeys">The keys that verify the token.</param>
    /// <param name="tokenType">The token type the parameters expect.</param>
    /// <returns>The parameters.</returns>
    public static CwtValidationParameters ListParameters(
        IReadOnlyCollection<SecretKey> validationKeys,
        string? tokenType = StatusListToken.CwtMediaType
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [ListIssuer],
            ValidationKeys = validationKeys,
            TokenType = tokenType,
        };

    /// <summary>
    /// Issues a status list token at <see cref="ListUri"/>.
    /// </summary>
    /// <param name="host">The test host that issues the token.</param>
    /// <param name="bits">The number of bits of each status.</param>
    /// <param name="statuses">The statuses of the list, added in order.</param>
    /// <param name="cancellationToken">A token that cancels the issuance.</param>
    /// <returns>The encoded token.</returns>
    public static async ValueTask<byte[]> IssueListAsync(
        CwtTestHost host,
        int bits,
        IReadOnlyList<byte> statuses,
        CancellationToken cancellationToken
    )
    {
        var list = new TokenStatusList(bits);
        foreach (var status in statuses)
        {
            list.Add(status);
        }

        var parameters = new CwtStatusListTokenParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = ListIssuer,
            Uri = ListUri,
            StatusList = list,
            ExpiresAt = CwtTestHost.StartTime.AddDays(1),
        };
        var service = host.Services.GetRequiredService<ICwtStatusListTokenService>();
        return await service.IssueAsync(parameters, cancellationToken);
    }
}
