// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1643 decision 7.
public sealed class SecurityEventTokenClaimExtensionsTests
{
    private const string Event1 =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
    private const string Event2 =
        "https://schemas.openid.net/secevent/risc/event-type/account-enabled";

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

    #region TryGetSecurityEvents Tests

    [Fact]
    public async Task TryGetSecurityEvents_WhenTheTokenHoldsTwoEvents_ReadsThemByType()
    {
        var decodedJwt = await DecodeAsync(
            """{"events":{"https://schemas.openid.net/secevent/risc/event-type/account-disabled":{"reason":"hijacking"},"https://schemas.openid.net/secevent/risc/event-type/account-enabled":{}}}""",
            CancellationToken.None
        );

        var read = decodedJwt.TryGetSecurityEvents(out var events);

        Assert.True(read);
        Assert.NotNull(events);
        Assert.Equal<string>([Event1, Event2], events.Keys);
        Assert.Equal("hijacking", events[Event1].GetProperty("reason").GetString());
    }

    [Fact]
    public async Task TryGetSecurityEvents_WhenTheEventsAreEmpty_ReturnsTrueWithNone()
    {
        var decodedJwt = await DecodeAsync("""{"events":{}}""", CancellationToken.None);

        var read = decodedJwt.TryGetSecurityEvents(out var events);

        Assert.True(read);
        Assert.NotNull(events);
        Assert.Empty(events);
    }

    [Theory]
    [InlineData("""{"sub":"alice"}""")]
    [InlineData("""{"events":null}""")]
    [InlineData("""{"events":"x"}""")]
    [InlineData("""{"events":[]}""")]
    [InlineData("""{"events":{"https://e.example/a":"x"}}""")]
    [InlineData("""{"events":{"https://e.example/a":null}}""")]
    [InlineData("""{"events":{"":{}}}""")]
    [InlineData("""{"events":{"https://e.example/a":{},"https://e.example/a":{}}}""")]
    public async Task TryGetSecurityEvents_WhenTheClaimIsMalformed_ReturnsFalseWithNone(
        string payloadJson
    )
    {
        var decodedJwt = await DecodeAsync(payloadJson, CancellationToken.None);

        var read = decodedJwt.TryGetSecurityEvents(out var events);

        Assert.False(read);
        Assert.Null(events);
    }

    [Fact]
    public void TryGetSecurityEvents_WhenTheTokenIsNull_ThrowsArgumentNullException()
    {
        DecodedJwt decodedJwt = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            decodedJwt.TryGetSecurityEvents(out _)
        );

        Assert.Equal("decodedJwt", exception.ParamName);
    }

    #endregion

    #region TryGetSecurityEvent Tests

    [Fact]
    public async Task TryGetSecurityEvent_WhenTheTokenHoldsTheEvent_ReadsIt()
    {
        var decodedJwt = await DecodeAsync(
            """{"events":{"https://schemas.openid.net/secevent/risc/event-type/account-disabled":{"reason":"hijacking"}}}""",
            CancellationToken.None
        );

        var read = decodedJwt.TryGetSecurityEvent(Event1, out var eventPayload);

        Assert.True(read);
        Assert.Equal("hijacking", eventPayload.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task TryGetSecurityEvent_WhenTheTokenLacksTheEvent_ReturnsFalse()
    {
        var decodedJwt = await DecodeAsync(
            """{"events":{"https://schemas.openid.net/secevent/risc/event-type/account-disabled":{}}}""",
            CancellationToken.None
        );

        var read = decodedJwt.TryGetSecurityEvent(Event2, out _);

        Assert.False(read);
    }

    [Fact]
    public async Task TryGetSecurityEvent_WhenTheEventsAreMalformed_ReturnsFalse()
    {
        var decodedJwt = await DecodeAsync(
            """{"events":{"https://schemas.openid.net/secevent/risc/event-type/account-disabled":"x"}}""",
            CancellationToken.None
        );

        var read = decodedJwt.TryGetSecurityEvent(Event1, out _);

        Assert.False(read);
    }

    [Fact]
    public async Task TryGetSecurityEvent_WhenTheEventTypeIsNull_ThrowsArgumentNullException()
    {
        var decodedJwt = await DecodeAsync("""{"events":{}}""", CancellationToken.None);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            decodedJwt.TryGetSecurityEvent(null!, out _)
        );

        Assert.Equal("eventType", exception.ParamName);
    }

    #endregion

    #region GetTransactionId Tests

    [Fact]
    public async Task GetTransactionId_WhenTheTokenHasATxn_ReturnsIt()
    {
        var decodedJwt = await DecodeAsync("""{"txn":"8675309"}""", CancellationToken.None);

        var transactionId = decodedJwt.GetTransactionId();

        Assert.Equal("8675309", transactionId);
    }

    [Fact]
    public async Task GetTransactionId_WhenTheTokenHasNoTxn_ReturnsNull()
    {
        var decodedJwt = await DecodeAsync("""{"sub":"alice"}""", CancellationToken.None);

        var transactionId = decodedJwt.GetTransactionId();

        Assert.Null(transactionId);
    }

    [Fact]
    public async Task GetTransactionId_WhenTheTxnIsANumber_ThrowsInvalidOperationException()
    {
        var decodedJwt = await DecodeAsync("""{"txn":8675309}""", CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetTransactionId());
    }

    #endregion

    #region GetTimeOfEvent Tests

    [Fact]
    public async Task GetTimeOfEvent_WhenTheTokenHasAToe_ReturnsIt()
    {
        var decodedJwt = await DecodeAsync("""{"toe":1471566154}""", CancellationToken.None);

        var timeOfEvent = decodedJwt.GetTimeOfEvent();

        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1471566154), timeOfEvent);
    }

    [Fact]
    public async Task GetTimeOfEvent_WhenTheTokenHasNoToe_ReturnsNull()
    {
        var decodedJwt = await DecodeAsync("""{"sub":"alice"}""", CancellationToken.None);

        var timeOfEvent = decodedJwt.GetTimeOfEvent();

        Assert.Null(timeOfEvent);
    }

    [Theory]
    [InlineData("""{"toe":"1471566154"}""")]
    [InlineData("""{"toe":null}""")]
    public async Task GetTimeOfEvent_WhenTheToeIsNotANumericDate_ThrowsInvalidOperationException(
        string payloadJson
    )
    {
        var decodedJwt = await DecodeAsync(payloadJson, CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetTimeOfEvent());
    }

    #endregion

    #region GetSubjectIdentifier Tests

    [Fact]
    public async Task GetSubjectIdentifier_WhenTheTokenHasAnEmailIdentifier_ReturnsIt()
    {
        var decodedJwt = await DecodeAsync(
            """{"sub_id":{"format":"email","email":"user@example.com"}}""",
            CancellationToken.None
        );

        var subjectIdentifier = decodedJwt.GetSubjectIdentifier();

        Assert.NotNull(subjectIdentifier);
        Assert.Equal("email", subjectIdentifier.Value.GetProperty("format").GetString());
        Assert.Equal("user@example.com", subjectIdentifier.Value.GetProperty("email").GetString());
    }

    [Fact]
    public async Task GetSubjectIdentifier_WhenTheTokenHasNoSubId_ReturnsNull()
    {
        var decodedJwt = await DecodeAsync("""{"sub":"alice"}""", CancellationToken.None);

        var subjectIdentifier = decodedJwt.GetSubjectIdentifier();

        Assert.Null(subjectIdentifier);
    }

    [Theory]
    [InlineData("""{"sub_id":"alice"}""")]
    [InlineData("""{"sub_id":{"email":"user@example.com"}}""")]
    [InlineData("""{"sub_id":{"format":""}}""")]
    [InlineData("""{"sub_id":{"format":1}}""")]
    public async Task GetSubjectIdentifier_WhenTheSubIdIsMalformed_ThrowsInvalidOperationException(
        string payloadJson
    )
    {
        var decodedJwt = await DecodeAsync(payloadJson, CancellationToken.None);

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetSubjectIdentifier());
    }

    #endregion
}
