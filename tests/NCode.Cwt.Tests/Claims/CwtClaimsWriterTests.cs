// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Cwt.Claims;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.Tests.Claims;

/// <summary>
/// Provides unit tests for the <see cref="CwtClaimsWriter"/> class.
/// </summary>
public class CwtClaimsWriterTests
{
    /// <summary>
    /// Builds the claims of the given issuance parameters at the test host's start time.
    /// </summary>
    /// <param name="host">The test host that supplies the serializer and the key converter.</param>
    /// <param name="parameters">The issuance parameters.</param>
    /// <returns>The claims.</returns>
    private static Dictionary<CoseLabel, CoseValue> Build(
        CwtTestHost host,
        CwtIssuanceParameters parameters
    )
    {
        var keyConverter = host.Services.GetRequiredService<ICoseKeyConverter>();
        return CwtClaimsWriter.Build(
            parameters,
            CwtTestHost.StartTime,
            host.Serializer,
            keyConverter
        );
    }

    /// <summary>
    /// Creates the issuance parameters of a token signed with an HMAC key, with the given status list reference and,
    /// when given, additional claims.
    /// </summary>
    /// <param name="host">The test host that supplies the HMAC key.</param>
    /// <param name="reference">The status list reference, or <see langword="null"/> for none.</param>
    /// <param name="additionalClaims">The additional claims, or <see langword="null"/> for none.</param>
    /// <returns>The issuance parameters.</returns>
    private static CwtIssuanceParameters Parameters(
        CwtTestHost host,
        StatusListReference? reference,
        IReadOnlyDictionary<CoseLabel, CoseValue>? additionalClaims = null
    )
    {
        var credentials = new CoseCredentials(host.Hmac(), CoseAlgorithms.HmacSha256);
        return additionalClaims is null
            ? new CwtIssuanceParameters
            {
                Credentials = credentials,
                StatusListReference = reference,
            }
            : new CwtIssuanceParameters
            {
                Credentials = credentials,
                StatusListReference = reference,
                AdditionalClaims = additionalClaims,
            };
    }

    /// <summary>
    /// A resolver that answers one status list token.
    /// </summary>
    /// <param name="token">The bytes to answer.</param>
    private sealed class FixedStatusListTokenResolver(byte[] token) : IStatusListTokenResolver
    {
        /// <inheritdoc />
        public ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
            string uri,
            string mediaType,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new ReadOnlyMemory<byte>(token));
    }

    #region Build Tests

    [Fact]
    public async Task Build_WhenAStatusListReferenceIsSet_WritesTheStatusClaim()
    {
        await using var host = new CwtTestHost();
        var reference = new StatusListReference(7, StatusListTestTokens.ListUri);

        var claims = Build(host, Parameters(host, reference));

        var expected = StatusListTestTokens.StatusClaim(7, StatusListTestTokens.ListUri);
        Assert.True(claims.TryGetValue(CwtClaimKeys.Status, out var status));
        Assert.Equal(expected.EncodedValue.ToArray(), status.EncodedValue.ToArray());
    }

    [Fact]
    public async Task Build_WhenNoStatusListReferenceIsSet_WritesNoStatusClaim()
    {
        await using var host = new CwtTestHost();

        var claims = Build(host, Parameters(host, null));

        Assert.False(claims.ContainsKey(CwtClaimKeys.Status));
    }

    [Fact]
    public async Task Build_WhenTheStatusClaimIsAlsoAdditional_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var reference = new StatusListReference(7, StatusListTestTokens.ListUri);
        var additional = new Dictionary<CoseLabel, CoseValue>
        {
            [CwtClaimKeys.Status] = StatusListTestTokens.StatusClaim(
                1,
                StatusListTestTokens.ListUri
            ),
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            Build(host, Parameters(host, reference, additional))
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task Build_WhenTheIssuedTokenNamesARevokedIndex_TheStatusCheckRefusesIt()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Valid, TokenStatuses.Invalid],
            CancellationToken.None
        );
        var resolver = new FixedStatusListTokenResolver(listToken);
        var check = new CwtTokenStatusCheck(resolver, StatusListTestTokens.ListParameters(host));
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
                Issuer = StatusListTestTokens.ListIssuer,
                ExpiresAt = CwtTestHost.StartTime.AddMinutes(5),
                StatusListReference = new StatusListReference(1, StatusListTestTokens.ListUri),
            },
            CancellationToken.None
        );
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [StatusListTestTokens.ListIssuer],
            ValidationKeys = [host.EcPublicKey()],
            TokenStatusCheck = check,
        };

        var result = await host.Validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.TokenRevoked, result.FailureCode);
    }

    #endregion
}
