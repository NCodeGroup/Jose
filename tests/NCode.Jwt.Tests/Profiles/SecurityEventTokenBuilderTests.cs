// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Profiles;

// See ADR-1641 decision 1, ADR-1643 decision 6 and ADR-1645.
public sealed class SecurityEventTokenBuilderTests
{
    private const string Issuer = "https://idp.example.com/";
    private const string Audience = "https://receiver.example.com/";
    private const string EventType =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";

    /// <summary>
    /// Gets the time the fake clock of the validation reports, which the builders issue the tokens at.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the events of a token: the account-disabled event with a <c>reason</c> member.
    /// </summary>
    /// <returns>The events by type URI.</returns>
    private static Dictionary<string, IReadOnlyDictionary<string, object>> CreateEvents() =>
        new(StringComparer.Ordinal)
        {
            [EventType] = new Dictionary<string, object> { ["reason"] = "hijacking" },
        };

    /// <summary>
    /// Creates <c>HS256</c> credentials over a key of 32 random bytes.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory and the algorithms, which the test owns.</param>
    /// <returns>The new credentials.</returns>
    private static JoseSigningCredentials CreateCredentials(ServiceProvider provider)
    {
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );
        return CreateCredentials(provider, key, AlgorithmCodes.DigitalSignature.HmacSha256);
    }

    /// <summary>
    /// Creates credentials that sign with a key and a signature algorithm.
    /// </summary>
    /// <param name="provider">The provider that holds the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="signatureAlgorithm">The code of the signature algorithm.</param>
    /// <returns>The new credentials.</returns>
    private static JoseSigningCredentials CreateCredentials(
        ServiceProvider provider,
        SecretKey key,
        string signatureAlgorithm
    )
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm(signatureAlgorithm, out var algorithm));
        return new JoseSigningCredentials(key, algorithm);
    }

    /// <summary>
    /// A subject identifier whose lookup finds a <c>format</c> member that its enumeration, which a copy reads, doesn't
    /// hold, so that a check of the caller's dictionary and a check of the copy disagree.
    /// </summary>
    private sealed class FormatOnlyOnLookupSubjectIdentifier : IReadOnlyDictionary<string, object>
    {
        /// <summary>
        /// Gets the members that the enumeration yields: an email and no format.
        /// </summary>
        private Dictionary<string, object> Members { get; } =
            new(StringComparer.Ordinal) { ["email"] = "alice@example.com" };

        /// <inheritdoc />
        public int Count => Members.Count;

        /// <inheritdoc />
        public IEnumerable<string> Keys => Members.Keys;

        /// <inheritdoc />
        public IEnumerable<object> Values => Members.Values;

        /// <inheritdoc />
        public object this[string key] =>
            TryGetValue(key, out var value) ? value : throw new KeyNotFoundException(key);

        /// <inheritdoc />
        public bool ContainsKey(string key) => TryGetValue(key, out _);

        /// <inheritdoc />
        public bool TryGetValue(string key, [MaybeNullWhen(false)] out object value)
        {
            if (key == "format")
            {
                value = "email";
                return true;
            }

            return Members.TryGetValue(key, out value);
        }

        /// <inheritdoc />
        public IEnumerator<KeyValuePair<string, object>> GetEnumerator() => Members.GetEnumerator();

        /// <inheritdoc />
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SecurityEventTokenBuilder(null!, Issuer, Audience, UtcNow, CreateEvents())
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new SecurityEventTokenBuilder(credentials, "", Audience, UtcNow, CreateEvents())
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new SecurityEventTokenBuilder(
                credentials,
                Issuer,
                StringValues.Empty,
                UtcNow,
                CreateEvents()
            )
        );

        Assert.Equal("audience", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheEventsAreNull_ThrowsArgumentNullException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SecurityEventTokenBuilder(credentials, Issuer, Audience, UtcNow, null!)
        );

        Assert.Equal("events", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenNoEventIsGiven_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new SecurityEventTokenBuilder(
                credentials,
                Issuer,
                Audience,
                UtcNow,
                new Dictionary<string, IReadOnlyDictionary<string, object>>()
            )
        );

        Assert.Equal("events", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnEventTypeIsEmpty_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var events = new Dictionary<string, IReadOnlyDictionary<string, object>>
        {
            [""] = new Dictionary<string, object>(),
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new SecurityEventTokenBuilder(credentials, Issuer, Audience, UtcNow, events)
        );

        Assert.Equal("events", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnEventIsNull_ThrowsArgumentException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var events = new Dictionary<string, IReadOnlyDictionary<string, object>>
        {
            [EventType] = null!,
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new SecurityEventTokenBuilder(credentials, Issuer, Audience, UtcNow, events)
        );

        Assert.Equal("events", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheEventsChangeAfterConstruction_KeepsTheEventsGiven()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var members = new Dictionary<string, object> { ["reason"] = "hijacking" };
        var events = new Dictionary<string, IReadOnlyDictionary<string, object>>
        {
            [EventType] = members,
        };
        var builder = new SecurityEventTokenBuilder(credentials, Issuer, Audience, UtcNow, events);

        events["urn:example:event:other"] = new Dictionary<string, object>();
        members["added"] = "later";

        var kept = Assert.Single(builder.Events);
        Assert.Equal(EventType, kept.Key);
        Assert.Equal<string>(["reason"], kept.Value.Keys);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheSecurityEventType()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        );

        var parameters = builder.Build();

        Assert.Equal("secevent+jwt", parameters.TokenType);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheIssuer()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        );

        var parameters = builder.Build();

        Assert.Equal(Issuer, parameters.Issuer);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheAudience()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        );

        var parameters = builder.Build();

        Assert.Equal(Audience, Assert.Single(parameters.Audience));
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheIssueTime()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        );

        var parameters = builder.Build();

        Assert.Equal(UtcNow, parameters.IssuedAt);
    }

    [Fact]
    public async Task Build_WhenNoExpirationIsSet_WritesNoLifetimeClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        );

        var parameters = builder.Build();

        Assert.False(parameters.EnsureTokenLifetime);
        Assert.Null(parameters.NotBefore);
        Assert.Null(parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenCalled_WritesTheEvents()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        );

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        var events = Assert.IsType<Dictionary<string, object>>(
            parameters.ExtraPayloadClaims["events"]
        );
        var eventPayload = Assert.IsType<Dictionary<string, object>>(events[EventType]);
        Assert.Equal("hijacking", eventPayload["reason"]);
    }

    [Fact]
    public async Task Build_WhenNoTokenIdIsSet_WritesSixteenRandomBytes()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        );

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        var tokenId = Assert.IsType<string>(parameters.ExtraPayloadClaims["jti"]);
        var bytes = BinaryTextEncoding.DecodeToArray(tokenId, BinaryTextFormat.Base64UrlStrict);
        Assert.Equal(16, bytes.Length);
    }

    [Fact]
    public async Task Build_WhenTheTokenIdIsSet_WritesIt()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            TokenId = "756E69717565206964656E746966696572",
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("756E69717565206964656E746966696572", parameters.ExtraPayloadClaims["jti"]);
    }

    [Fact]
    public async Task Build_WhenTheTokenIdIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            TokenId = "",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The token identifier is empty.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheOptionalClaimsAreSet_WritesThem()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var timeOfEvent = UtcNow.AddMinutes(-5);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            Subject = "alice",
            SubjectIdentifier = new Dictionary<string, object>
            {
                ["format"] = "email",
                ["email"] = "alice@example.com",
            },
            TransactionId = "8675309",
            TimeOfEvent = timeOfEvent,
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("alice", parameters.ExtraPayloadClaims["sub"]);
        Assert.Equal("8675309", parameters.ExtraPayloadClaims["txn"]);
        Assert.Equal(timeOfEvent.ToUnixTimeSeconds(), parameters.ExtraPayloadClaims["toe"]);
        var subjectIdentifier = Assert.IsType<Dictionary<string, object>>(
            parameters.ExtraPayloadClaims["sub_id"]
        );
        Assert.Equal("email", subjectIdentifier["format"]);
    }

    [Fact]
    public async Task Build_WhenTheSubjectIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            Subject = "",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The subject is empty.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheTransactionIdentifierIsEmpty_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            TransactionId = "",
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The transaction identifier is empty.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheSubjectIdentifierHasNoFormat_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            SubjectIdentifier = new Dictionary<string, object> { ["email"] = "alice@example.com" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The subject identifier has no non-empty string 'format' member.",
            exception.Message
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData(1)]
    public async Task Build_WhenTheSubjectIdentifierFormatIsNotANonEmptyString_ThrowsInvalidOperationException(
        object format
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            SubjectIdentifier = new Dictionary<string, object>
            {
                ["email"] = "alice@example.com",
                ["format"] = format,
            },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The subject identifier has no non-empty string 'format' member.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenTheCopiedSubjectIdentifierHasNoFormat_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var subjectIdentifier = new FormatOnlyOnLookupSubjectIdentifier();
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            SubjectIdentifier = subjectIdentifier,
        };
        Assert.True(subjectIdentifier.ContainsKey("format"));

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            "The subject identifier has no non-empty string 'format' member.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenTheTokenExpiresWhenItIsIssued_ThrowsInvalidOperationException()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            Expires = UtcNow,
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal("The token must expire after it is issued.", exception.Message);
    }

    [Fact]
    public async Task Build_WhenTheTokenExpiresAfterItIsIssued_WritesTheExpiration()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            Expires = UtcNow.AddSeconds(1),
        };

        var parameters = builder.Build();

        Assert.Equal(UtcNow.AddSeconds(1), parameters.Expires);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Jti)]
    [InlineData(JoseClaimNames.Payload.Events)]
    [InlineData(JoseClaimNames.Payload.Txn)]
    [InlineData(JoseClaimNames.Payload.Toe)]
    [InlineData(JoseClaimNames.Payload.SubId)]
    [InlineData(JoseClaimNames.Payload.Nonce)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWritesOrProhibits_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "other-value" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The extra payload claims hold the '{claimName}' claim, which the builder writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenAnExtraClaimIsAnother_WritesIt()
    {
        const string claimName = "https://idp.example.com/tenant";
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = CreateCredentials(provider);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "tenant-1" },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("tenant-1", parameters.ExtraPayloadClaims[claimName]);
    }

    [Fact]
    public async Task Build_WhenEncodedAndValidated_IsValidAndReadsBackTheClaims()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );
        var credentials = CreateCredentials(
            provider,
            key,
            AlgorithmCodes.DigitalSignature.HmacSha256
        );
        var timeOfEvent = UtcNow.AddMinutes(-5);
        var builder = new SecurityEventTokenBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateEvents()
        )
        {
            TransactionId = "8675309",
            TimeOfEvent = timeOfEvent,
        };
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(builder.Build(), CancellationToken.None);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateSecurityEventToken(Issuer, Audience);

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.NotNull(result.DecodedJwt);
        Assert.True(result.DecodedJwt.TryGetSecurityEvent(EventType, out var eventPayload));
        Assert.Equal("hijacking", eventPayload.GetProperty("reason").GetString());
        Assert.Equal("8675309", result.DecodedJwt.GetTransactionId());
        Assert.Equal(
            DateTimeOffset.FromUnixTimeSeconds(timeOfEvent.ToUnixTimeSeconds()),
            result.DecodedJwt.GetTimeOfEvent()
        );
    }

    #endregion
}
