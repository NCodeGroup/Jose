// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1643 decision 7.
public sealed class LogoutTokenClaimExtensionsTests
{
    /// <summary>
    /// Decodes a token whose payload is the given JSON.
    /// </summary>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The decoded token.</returns>
    private static async ValueTask<DecodedJwt> DecodeAsync(
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        await using var provider = ValidationContexts.CreateProvider();
        return ValidationContexts
            .Create(
                provider,
                new ProhibitedClaimRequirement(JoseClaimNames.Payload.Nonce),
                """{"alg":"HS256"}""",
                payloadJson
            )
            .DecodedJwt;
    }

    #region GetSessionId Tests

    [Fact]
    public async Task GetSessionId_WhenTheTokenHasASid_ReturnsIt()
    {
        var decodedJwt = await DecodeAsync(
            """{"sid":"08a5019c-17e1-4977-8f42-65a12843ea02"}""",
            CancellationToken.None
        );

        var sessionId = decodedJwt.GetSessionId();

        Assert.Equal("08a5019c-17e1-4977-8f42-65a12843ea02", sessionId);
    }

    [Fact]
    public async Task GetSessionId_WhenTheTokenHasNoSid_ReturnsNull()
    {
        var decodedJwt = await DecodeAsync("""{"sub":"alice"}""", CancellationToken.None);

        var sessionId = decodedJwt.GetSessionId();

        Assert.Null(sessionId);
    }

    [Fact]
    public async Task GetSessionId_WhenTheSidIsANumber_ThrowsInvalidOperationException()
    {
        var decodedJwt = await DecodeAsync("""{"sid":42}""", CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetSessionId());
    }

    #endregion
}
