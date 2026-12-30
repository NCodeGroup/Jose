// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Moq;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Cwt.Tests.Validation;

public class DefaultCwtValidatorTests
{
    private const string Issuer = "coap://as.example.com";
    private const string Audience = "coap://light.example.com";

    private static byte[] Hex(string hex) =>
        BinaryTextEncoding.DecodeToArray(hex, BinaryTextFormat.HexUpper);

    private static CwtValidationParameters Parameters(
        CwtTestHost host,
        Func<CwtValidationParameters, CwtValidationParameters>? customize = null
    )
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            ValidationKeys = [host.EcPublicKey()],
        };
        return customize?.Invoke(parameters) ?? parameters;
    }

    private static async ValueTask<CwtValidationResult> ValidateAsync(
        CwtTestHost host,
        byte[] token,
        CwtValidationParameters parameters,
        CancellationToken cancellationToken
    ) => await host.Validator.ValidateAsync(token, parameters, cancellationToken);

    /// <summary>
    /// Issues a token that the ES256 key signs and an <c>A128GCM</c> key encrypts under
    /// <see cref="CwtTestHost.PartialIv"/> and <see cref="CwtTestHost.BaseIv"/>.
    /// </summary>
    private static ValueTask<byte[]> IssuePartialIvAsync(
        CwtTestHost host,
        SecretKey key,
        CancellationToken cancellationToken
    )
    {
        var issuance = Issuance(host, CwtTestHost.StartTime);
        return host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                EncryptionCredentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                EncryptionBaseIv = CwtTestHost.Hex(CwtTestHost.BaseIv),
                EncryptionPartialIv = CwtTestHost.Hex(CwtTestHost.PartialIv),
            },
            cancellationToken
        );
    }

    /// <summary>
    /// Creates the validation parameters that decrypt an <c>A128GCM</c> token with a key and a Base IV.
    /// </summary>
    private static CwtValidationParameters PartialIvParameters(
        CwtTestHost host,
        SecretKey key,
        ReadOnlyMemory<byte>? baseIv
    ) => Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = p.ValidAlgorithms,
            ValidIssuers = p.ValidIssuers,
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = p.ValidationKeys,
            DecryptionKeys = [key],
            ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            DecryptionBaseIv = baseIv,
        });

    private static CwtIssuanceParameters Issuance(CwtTestHost host, DateTimeOffset now) =>
        new()
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = Issuer,
            Audiences = [Audience],
            IssuedAt = now,
            ExpiresAt = now + TimeSpan.FromHours(1),
        };

    private static ValueTask<byte[]> IssueWithoutExpirationAsync(
        CwtTestHost host,
        CancellationToken cancellationToken
    ) =>
        host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
                Issuer = Issuer,
                Audiences = [Audience],
            },
            cancellationToken
        );

    private static CwtValidationParameters Lifetime(
        CwtTestHost host,
        TimeSpan? maxLifetime = null,
        bool requireNotBefore = false,
        bool requireIssuedAt = false,
        TimeSpan? clockSkew = null
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            ValidationKeys = [host.EcPublicKey()],
            MaxLifetime = maxLifetime,
            RequireNotBefore = requireNotBefore,
            RequireIssuedAt = requireIssuedAt,
            ClockSkew = clockSkew ?? TimeSpan.FromMinutes(5),
        };

    private static ValueTask<byte[]> IssueLifetimeAsync(
        CwtTestHost host,
        DateTimeOffset? notBefore,
        DateTimeOffset? issuedAt,
        DateTimeOffset? expiresAt,
        CancellationToken cancellationToken
    ) =>
        host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
                Issuer = Issuer,
                Audiences = [Audience],
                NotBefore = notBefore,
                IssuedAt = issuedAt,
                ExpiresAt = expiresAt,
            },
            cancellationToken
        );

    private static ValueTask<byte[]> SignClaimsAsync(
        CwtTestHost host,
        Dictionary<CoseLabel, CoseValue> claims,
        CancellationToken cancellationToken
    ) =>
        host.Serializer.EncodeSign1Async(
            host.Serializer.EncodeMap(claims),
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            cancellationToken
        );

    private static CoseValue NumericDate(DateTimeOffset instant) =>
        CoseValue.FromInt64(instant.ToUnixTimeSeconds());

    private static async ValueTask<byte[]> IssueTypedAsync(
        CwtTestHost host,
        bool typed,
        CancellationToken cancellationToken
    )
    {
        var issuance = Issuance(host, CwtTestHost.StartTime);
        return await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                TokenType = typed ? "application/example+cwt" : null,
            },
            cancellationToken
        );
    }

    private static CwtValidationParameters ExpectingType(CwtTestHost host, string type) =>
        Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = p.ValidAlgorithms,
            ValidIssuers = p.ValidIssuers,
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = p.ValidationKeys,
            TokenType = type,
        });

    private static X509ChainPolicy Anchoring(X509Certificate2 anchor)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(anchor);
        return policy;
    }

    private static CwtValidationParameters ChainPolicy(X509ChainPolicy policy) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            CertificateChainPolicy = policy,
        };

    private static ValueTask<byte[]> IssueWithChainAsync(
        CwtTestHost host,
        TestAuthority authority,
        CancellationToken cancellationToken
    ) =>
        host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(
                    authority.CreateSigningKey(host.KeyFactory),
                    CoseAlgorithms.Es256
                ),
                Issuer = Issuer,
                Audiences = [Audience],
                IssuedAt = CwtTestHost.StartTime,
                ExpiresAt = CwtTestHost.StartTime + TimeSpan.FromHours(1),
                CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
            },
            cancellationToken
        );

    /// <summary>
    /// Issues a token that names the status list token at <see cref="StatusListTestTokens.ListUri"/> in its
    /// <c>status</c> claim.
    /// </summary>
    /// <param name="host">The test host that issues the token.</param>
    /// <param name="cancellationToken">A token that cancels the issuance.</param>
    /// <returns>The encoded token.</returns>
    private static ValueTask<byte[]> IssueReferencingAsync(
        CwtTestHost host,
        CancellationToken cancellationToken
    ) =>
        host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = CwtTestHost.StartTime.AddHours(1),
                AdditionalClaims = new Dictionary<CoseLabel, CoseValue>
                {
                    [CwtClaimKeys.Status] = StatusListTestTokens.StatusClaim(
                        0,
                        StatusListTestTokens.ListUri
                    ),
                },
            },
            cancellationToken
        );

    /// <summary>
    /// Creates parameters that accept the tokens of <paramref name="validIssuer"/> and check their status.
    /// </summary>
    /// <param name="host">The test host whose public key verifies the tokens.</param>
    /// <param name="validIssuer">The issuer the parameters accept.</param>
    /// <param name="check">The status check.</param>
    /// <returns>The parameters.</returns>
    private static CwtValidationParameters StatusChecked(
        CwtTestHost host,
        string validIssuer,
        CwtTokenStatusCheck check
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [validIssuer],
            ValidAudiences = [Audience],
            ValidationKeys = [host.EcPublicKey()],
            TokenStatusCheck = check,
        };

    #region ValidateAsync Tests

    [Fact]
    public async Task ValidateAsync_SignedExample_IsValid()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            Parameters(host),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(Issuer, result.Claims.Issuer);
        Assert.Equal(CoseMessageType.Sign1, result.Message.MessageType);
        Assert.Null(result.Decryption);
    }

    [Fact]
    public async Task ValidateAsync_SignedExampleUnderTheCwtTag_IsValid()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        var token = Hex("D83D" + CwtVectors.SignedCwt);

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Theory]
    [InlineData(CwtVectors.MacedCwt)]
    [InlineData("D83D" + CwtVectors.MacedCwt)]
    public async Task ValidateAsync_MacedExample_IsValid(string hex)
    {
        await using var host = new CwtTestHost(
            CwtVectors.RfcTime,
            [CoseAlgorithms.HmacSha256Truncated64]
        );
        var parameters = Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256Truncated64],
            ValidIssuers = p.ValidIssuers,
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = [host.Hmac()],
        });

        var result = await ValidateAsync(host, Hex(hex), parameters, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(CoseMessageType.Mac0, result.Message.MessageType);
    }

    [Theory]
    [InlineData("2015-10-05T17:20:00Z", false, CwtValidationFailureCodes.Expired)]
    [InlineData("2015-10-05T17:12:00Z", true, null)]
    [InlineData("2015-10-04T07:40:00Z", false, CwtValidationFailureCodes.NotYetValid)]
    public async Task ValidateAsync_SignedExampleAtATime_AppliesTheLifetime(
        string instant,
        bool expectedValid,
        string? expectedCode
    )
    {
        await using var host = new CwtTestHost(
            DateTimeOffset.Parse(instant, System.Globalization.CultureInfo.InvariantCulture)
        );

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            Parameters(host),
            CancellationToken.None
        );

        Assert.Equal(expectedValid, result.IsValid);
        Assert.Equal(expectedCode, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_AlgorithmNotPermitted_ReportsTheCoseCode()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        var parameters = Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es384],
            ValidIssuers = p.ValidIssuers,
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = p.ValidationKeys,
        });

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            parameters,
            CancellationToken.None
        );

        Assert.Equal(CoseFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_UntaggedMessage_RequiresTheMessageType()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        var untagged = Hex(CwtVectors.SignedCwt)[1..];

        var refused = await ValidateAsync(host, untagged, Parameters(host), CancellationToken.None);
        var accepted = await ValidateAsync(
            host,
            untagged,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                UntaggedMessageType = CoseMessageType.Sign1,
            }),
            CancellationToken.None
        );

        Assert.Equal(CoseFailureCodes.UntaggedMessage, refused.FailureCode);
        Assert.True(accepted.IsValid, accepted.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_AnotherIssuer_ReportsInvalidIssuer()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        var parameters = Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = p.ValidAlgorithms,
            ValidIssuers = ["coap://other.example.com"],
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = p.ValidationKeys,
        });

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            parameters,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_TokenWithAudienceAndNoneNamed_ReportsInvalidAudience()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        var parameters = Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = p.ValidAlgorithms,
            ValidIssuers = p.ValidIssuers,
            ValidationKeys = p.ValidationKeys,
        });

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            parameters,
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_TokenWithoutAudienceAndAudiencesNamed_ReportsInvalidAudience()
    {
        await using var host = new CwtTestHost();
        var issuance = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = Issuer,
            ExpiresAt = CwtTestHost.StartTime + TimeSpan.FromHours(1),
        };
        var token = await host.Issuer.IssueAsync(issuance, CancellationToken.None);

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_TokenWithoutAudienceAndNoneNamed_IsValid()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
                Issuer = Issuer,
                ExpiresAt = CwtTestHost.StartTime + TimeSpan.FromHours(1),
            },
            CancellationToken.None
        );
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = [host.EcPublicKey()],
        };

        var result = await ValidateAsync(host, token, parameters, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_TokenWithoutExpiration_ReportsInvalidLifetime()
    {
        await using var host = new CwtTestHost();
        var token = await IssueWithoutExpirationAsync(host, CancellationToken.None);

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_TokenWithoutExpirationWhenNotRequired_IsValid()
    {
        await using var host = new CwtTestHost();
        var token = await IssueWithoutExpirationAsync(host, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                ValidIssuers = [Issuer],
                ValidAudiences = [Audience],
                ValidationKeys = [host.EcPublicKey()],
                RequireExpirationTime = false,
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_LifetimeBeyondTheMaximum_ReportsInvalidLifetime()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                MaxLifetime = TimeSpan.FromMinutes(30),
            }),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_RequiredNotBeforeMissing_ReportsInvalidLifetime()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Lifetime(host, requireNotBefore: true),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_RequiredIssuedAtMissing_ReportsInvalidLifetime()
    {
        await using var host = new CwtTestHost();
        var now = CwtTestHost.StartTime;
        var token = await SignClaimsAsync(
            host,
            new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer),
                [CwtClaimKeys.Audience] = CoseValue.FromTextString(Audience),
                [CwtClaimKeys.ExpirationTime] = NumericDate(now + TimeSpan.FromHours(1)),
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Lifetime(host, requireIssuedAt: true),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_NotBeforeAfterExpiration_ReportsInvalidLifetime()
    {
        await using var host = new CwtTestHost();
        var now = CwtTestHost.StartTime;
        var token = await SignClaimsAsync(
            host,
            new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer),
                [CwtClaimKeys.Audience] = CoseValue.FromTextString(Audience),
                [CwtClaimKeys.IssuedAt] = NumericDate(now),
                [CwtClaimKeys.NotBefore] = NumericDate(now + TimeSpan.FromHours(2)),
                [CwtClaimKeys.ExpirationTime] = NumericDate(now + TimeSpan.FromHours(1)),
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Lifetime(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Theory]
    [InlineData(4, true, null)]
    [InlineData(6, false, CwtValidationFailureCodes.NotYetValid)]
    public async Task ValidateAsync_NotBeforeAgainstTheClockSkew_AppliesTheSkew(
        int minutes,
        bool expectedValid,
        string? expectedCode
    )
    {
        await using var host = new CwtTestHost();
        var now = CwtTestHost.StartTime;
        var token = await IssueLifetimeAsync(
            host,
            now + TimeSpan.FromMinutes(minutes),
            now,
            now + TimeSpan.FromHours(1),
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Lifetime(host), CancellationToken.None);

        Assert.Equal(expectedValid, result.IsValid);
        Assert.Equal(expectedCode, result.FailureCode);
    }

    [Theory]
    [InlineData(4, true, null)]
    [InlineData(6, false, CwtValidationFailureCodes.NotYetValid)]
    public async Task ValidateAsync_IssuedAtAgainstTheClockSkew_AppliesTheSkew(
        int minutes,
        bool expectedValid,
        string? expectedCode
    )
    {
        await using var host = new CwtTestHost();
        var now = CwtTestHost.StartTime;
        var token = await IssueLifetimeAsync(
            host,
            null,
            now + TimeSpan.FromMinutes(minutes),
            now + TimeSpan.FromHours(1),
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Lifetime(host), CancellationToken.None);

        Assert.Equal(expectedValid, result.IsValid);
        Assert.Equal(expectedCode, result.FailureCode);
    }

    [Theory]
    [InlineData(20, false, CwtValidationFailureCodes.InvalidLifetime)]
    [InlineData(10, true, null)]
    public async Task ValidateAsync_MaxLifetimeWithAnEarlierNotBefore_IsMeasuredFromTheNotBefore(
        int notBeforeMinutesAgo,
        bool expectedValid,
        string? expectedCode
    )
    {
        await using var host = new CwtTestHost();
        var now = CwtTestHost.StartTime;
        var token = await IssueLifetimeAsync(
            host,
            now - TimeSpan.FromMinutes(notBeforeMinutesAgo),
            now,
            now + TimeSpan.FromMinutes(15),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Lifetime(host, maxLifetime: TimeSpan.FromMinutes(30)),
            CancellationToken.None
        );

        Assert.Equal(expectedValid, result.IsValid);
        Assert.Equal(expectedCode, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_ClockSkewAtTheMaximum_AcceptsAnIssuedToken()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Lifetime(host, clockSkew: TimeSpan.MaxValue),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_RequiredClaimMissing_ReportsMissingClaim()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                RequiredClaims = [CwtClaimKeys.Scope],
            }),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.MissingClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_DeclaredTokenType_IsValid()
    {
        await using var host = new CwtTestHost();
        var token = await IssueTypedAsync(host, typed: true, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            ExpectingType(host, "application/example+cwt"),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_OtherTokenType_ReportsInvalidTokenType()
    {
        await using var host = new CwtTestHost();
        var token = await IssueTypedAsync(host, typed: true, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            ExpectingType(host, "other"),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_UndeclaredTokenType_ReportsInvalidTokenType()
    {
        await using var host = new CwtTestHost();
        var token = await IssueTypedAsync(host, typed: false, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            ExpectingType(host, "application/example+cwt"),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_EncryptedSignedToken_IsValidWithDecryptionKeys()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var issuance = Issuance(host, CwtTestHost.StartTime);
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                EncryptionCredentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            },
            CancellationToken.None
        );

        var accepted = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [key],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            }),
            CancellationToken.None
        );

        Assert.True(accepted.IsValid, accepted.FailureReason);
        Assert.NotNull(accepted.Decryption);
    }

    [Fact]
    public async Task ValidateAsync_PartialIvTokenWithDecryptionBaseIv_IsValid()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var token = await IssuePartialIvAsync(host, key, CancellationToken.None);

        var accepted = await ValidateAsync(
            host,
            token,
            PartialIvParameters(host, key, CwtTestHost.Hex(CwtTestHost.BaseIv)),
            CancellationToken.None
        );

        Assert.True(accepted.IsValid, accepted.FailureReason);
        Assert.NotNull(accepted.Decryption);
    }

    [Fact]
    public async Task ValidateAsync_PartialIvTokenWithoutDecryptionBaseIv_ReportsInvalidHeader()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var token = await IssuePartialIvAsync(host, key, CancellationToken.None);

        var refused = await ValidateAsync(
            host,
            token,
            PartialIvParameters(host, key, null),
            CancellationToken.None
        );

        Assert.False(refused.IsValid);
        Assert.Equal(CoseFailureCodes.InvalidHeader, refused.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_EncryptedTokenWithoutDecryptionKeys_ReportsInvalidToken()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var issuance = Issuance(host, CwtTestHost.StartTime);
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                EncryptionCredentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            },
            CancellationToken.None
        );

        var refused = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidToken, refused.FailureCode);
        Assert.Equal(
            "An encrypted CWT is not accepted because no decryption keys were provided.",
            refused.FailureReason
        );
    }

    [Fact]
    public async Task ValidateAsync_EncryptionOverTheClaimsSetAlone_ReportsInvalidToken()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var claims = host.Serializer.EncodeMap(
            new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer),
            }
        );
        var token = host.Serializer.EncodeEncrypt0(
            claims,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters()
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [key],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            }),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidToken, result.FailureCode);
        Assert.Equal(
            "The encrypted CWT does not enclose a signed or authenticated message.",
            result.FailureReason
        );
    }

    [Fact]
    public async Task ValidateAsync_EncryptionOverAnEncryptedMessage_ReportsInvalidToken()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var claims = host.Serializer.EncodeMap(
            new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer),
            }
        );
        var credentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm);
        var inner = host.Serializer.EncodeEncrypt0(
            claims,
            credentials,
            new CoseEncodingParameters()
        );
        var token = host.Serializer.EncodeEncrypt0(
            inner,
            credentials,
            new CoseEncodingParameters()
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [key],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            }),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidToken, result.FailureCode);
        Assert.Equal(
            "The encrypted CWT does not enclose a signed or authenticated message.",
            result.FailureReason
        );
    }

    [Fact]
    public async Task ValidateAsync_IssuerClaimOfTheWrongForm_ReportsInvalidClaim()
    {
        await using var host = new CwtTestHost();
        var claims = host.Serializer.EncodeMap(
            new Dictionary<CoseLabel, CoseValue> { [CwtClaimKeys.Issuer] = CoseValue.FromInt64(1) }
        );
        var token = await host.Serializer.EncodeSign1Async(
            claims,
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_ContentThatIsNotAMap_ReportsInvalidToken()
    {
        await using var host = new CwtTestHost();
        var token = await host.Serializer.EncodeSign1Async(
            Hex("01"),
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidToken, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_ResolverDelegate_ReceivesTheInspectedMessage()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        CoseMessageInfo? received = null;
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            ResolveValidationKeysAsync = (message, _) =>
            {
                received = message;
                return ValueTask.FromResult<IReadOnlyCollection<SecretKey>>([host.EcPublicKey()]);
            },
        };

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            parameters,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.NotNull(received);
        Assert.Equal(CoseMessageType.Sign1, received.MessageType);
    }

    [Fact]
    public async Task ValidateAsync_IssuerAddedToTheCallersListAfterwards_ReportsInvalidIssuer()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );
        List<string> validIssuers = ["coap://other.example.com"];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = validIssuers,
            ValidAudiences = [Audience],
            ResolveValidationKeysAsync = (_, _) =>
            {
                validIssuers.Add(Issuer);
                return ValueTask.FromResult<IReadOnlyCollection<SecretKey>>([host.EcPublicKey()]);
            },
        };

        var result = await ValidateAsync(host, token, parameters, CancellationToken.None);

        Assert.Contains(Issuer, validIssuers);
        Assert.False(
            result.IsValid,
            "The validator accepted an issuer added to the list after the parameters were built."
        );
        Assert.Equal(CwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_WrongKey_ReportsInvalidSignature()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        var other = host.KeyFactory.CreateEcc(
            new KeyMetadata(),
            System.Security.Cryptography.ECDsa.Create(
                System.Security.Cryptography.ECCurve.NamedCurves.nistP256
            )
        );

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = [other],
            }),
            CancellationToken.None
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, result.FailureCode);
        Assert.DoesNotContain(CwtVectors.SignedCwt[..40], result.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_MalformedToken_FailsWithoutCarryingTheToken()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);

        var result = await ValidateAsync(
            host,
            Hex("D2FF"),
            Parameters(host),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CoseFailureCodes.InvalidMessage, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_InvalidParameters_ThrowNamingTheRule()
    {
        await using var host = new CwtTestHost();
        var token = Hex(CwtVectors.SignedCwt);
        var valid = Parameters(host);

        CwtValidationParameters With(
            IReadOnlyCollection<int>? algorithms = null,
            IReadOnlyCollection<string>? issuers = null,
            bool keys = true,
            TimeSpan? skew = null,
            TimeSpan? maxLifetime = null,
            IReadOnlyCollection<string>? audiences = null,
            IReadOnlyCollection<SecretKey>? decryptionKeys = null
        ) =>
            new()
            {
                ValidAlgorithms = algorithms ?? valid.ValidAlgorithms,
                ValidIssuers = issuers ?? valid.ValidIssuers,
                ValidationKeys = keys ? valid.ValidationKeys : null,
                ClockSkew = skew ?? valid.ClockSkew,
                MaxLifetime = maxLifetime,
                ValidAudiences = audiences ?? valid.ValidAudiences,
                DecryptionKeys = decryptionKeys,
            };

        var invalid = new (CwtValidationParameters Parameters, string Expected)[]
        {
            (With(algorithms: []), "At least one valid algorithm"),
            (With(issuers: []), "At least one valid issuer"),
            (With(issuers: [""]), "At least one valid issuer"),
            (With(keys: false), "The validation keys"),
            (With(skew: TimeSpan.FromSeconds(-1)), "The clock skew must not be negative"),
            (With(maxLifetime: TimeSpan.Zero), "The maximum lifetime must be positive"),
            (With(audiences: []), "When valid audiences are given"),
            (With(decryptionKeys: [host.Aes()]), "When decryption keys are given"),
        };

        foreach (var (parameters, expected) in invalid)
        {
            var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
                await host.Validator.ValidateAsync(token, parameters, CancellationToken.None)
            );
            Assert.StartsWith(expected, exception.Message);
        }
    }

    [Fact]
    public async Task ValidateAsync_CanceledToken_Throws()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await host.Validator.ValidateAsync(
                Hex(CwtVectors.SignedCwt),
                Parameters(host),
                new CancellationToken(canceled: true)
            )
        );
    }

    [Fact]
    public async Task ValidateAsync_TruncatedTag_ReportsInvalidMessage()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);

        var result = await ValidateAsync(host, Hex("D8"), Parameters(host), CancellationToken.None);

        Assert.Equal(CoseFailureCodes.InvalidMessage, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_ResolverReturningNull_ReportsKeyNotFound()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            ResolveValidationKeysAsync = (_, _) =>
                ValueTask.FromResult<IReadOnlyCollection<SecretKey>>(null!),
        };

        var result = await ValidateAsync(
            host,
            Hex(CwtVectors.SignedCwt),
            parameters,
            CancellationToken.None
        );

        Assert.Equal(CoseFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_IntegerTokenType_ReportsInvalidTokenType()
    {
        await using var host = new CwtTestHost();
        var claims = host.Serializer.EncodeMap(
            new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer),
                [CwtClaimKeys.Audience] = CoseValue.FromTextString(Audience),
                [CwtClaimKeys.ExpirationTime] = NumericDate(
                    CwtTestHost.StartTime + TimeSpan.FromHours(1)
                ),
            }
        );
        var token = await host.Serializer.EncodeSign1Async(
            claims,
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            new CoseEncodingParameters
            {
                ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.Type] = CoseValue.FromInt64(61),
                },
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            ExpectingType(host, "application/example+cwt"),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_TokenWithoutIssuer_ReportsInvalidIssuer()
    {
        await using var host = new CwtTestHost();
        var token = await SignClaimsAsync(
            host,
            new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Audience] = CoseValue.FromTextString(Audience),
                [CwtClaimKeys.ExpirationTime] = NumericDate(
                    CwtTestHost.StartTime + TimeSpan.FromHours(1)
                ),
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_OtherAudience_ReportsInvalidAudience()
    {
        await using var host = new CwtTestHost();
        var issuance = Issuance(host, CwtTestHost.StartTime);
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = ["coap://other.example.com"],
                ExpiresAt = issuance.ExpiresAt,
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Theory]
    [InlineData(10, true, null)]
    [InlineData(60, false, CwtValidationFailureCodes.InvalidLifetime)]
    public async Task ValidateAsync_MaxLifetimeWithoutAStart_IsMeasuredFromTheLatestStart(
        int expiresInMinutes,
        bool expectedValid,
        string? expectedCode
    )
    {
        await using var host = new CwtTestHost();
        var token = await SignClaimsAsync(
            host,
            new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer),
                [CwtClaimKeys.Audience] = CoseValue.FromTextString(Audience),
                [CwtClaimKeys.ExpirationTime] = NumericDate(
                    CwtTestHost.StartTime + TimeSpan.FromMinutes(expiresInMinutes)
                ),
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Lifetime(host, maxLifetime: TimeSpan.FromMinutes(30)),
            CancellationToken.None
        );

        Assert.Equal(expectedValid, result.IsValid);
        Assert.Equal(expectedCode, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_EncryptedWithRecipients_IsValidWithDecryptionKeys()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var issuance = Issuance(host, CwtTestHost.StartTime);
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                EncryptionRecipients = new CoseRecipients(
                    CoseAlgorithms.A128Gcm,
                    [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.A128Kw))]
                ),
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [key],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.A128Kw],
            }),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(CoseMessageType.Encrypt, result.Decryption?.MessageType);
    }

    [Fact]
    // See ADR-1733.
    public async Task ValidateAsync_EncryptedToARemoteKey_DecryptsThroughTheService()
    {
        await using var host = new CwtTestHost();
        using var heldRsa = RSA.Create(2048);
        var decryptor = new Mock<IRemoteKeyDecryptor>(MockBehavior.Strict);
        decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(
                (RemoteDecryptionRequest request, Memory<byte> plaintext, CancellationToken _) =>
                {
                    var bytes = heldRsa.Decrypt(
                        request.Ciphertext.ToArray(),
                        RSAEncryptionPadding.OaepSHA256
                    );
                    bytes.CopyTo(plaintext);
                    return ValueTask.FromResult(bytes.Length);
                }
            )
            .Verifiable(Times.Once());
        var remoteKey = host.KeyFactory.CreateRsaRemote(
            new KeyMetadata { KeyId = "remote-rsa", Use = SecretKeyUses.Encryption },
            heldRsa.ExportSubjectPublicKeyInfo(),
            new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.AwsKms,
                    isDescribed: true,
                    [new(typeof(IRemoteKeyDecryptor), decryptor.Object)]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "remote-key-1"),
                Algorithm = new RemoteDecryptionAlgorithm
                {
                    Provider = RemoteKeyProviderNames.AwsKms,
                    Algorithm = "RSA-OAEP-256",
                    SecretType = "rsa",
                    KeySizeBits = 2048,
                    KeySpec = "RSA_2048",
                    EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
                },
            }
        );
        var issuance = Issuance(host, CwtTestHost.StartTime);
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                EncryptionRecipients = new CoseRecipients(
                    CoseAlgorithms.A128Gcm,
                    [
                        new CoseRecipient(
                            new CoseCredentials(remoteKey, CoseAlgorithms.RsaesOaepSha256)
                        ),
                    ]
                ),
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [remoteKey],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.RsaesOaepSha256],
            }),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Same(remoteKey, result.Decryption?.Key);
        decryptor.Verify();
    }

    [Fact]
    // See ADR-1739.
    public async Task ValidateAsync_MacedToARemoteKey_VerifiesThroughTheService()
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        using var heldRsa = RSA.Create(2048);
        var decryptor = new Mock<IRemoteKeyDecryptor>(MockBehavior.Strict);
        decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                (RemoteDecryptionRequest request, Memory<byte> plaintext, CancellationToken _) =>
                {
                    var bytes = heldRsa.Decrypt(
                        request.Ciphertext.ToArray(),
                        RSAEncryptionPadding.OaepSHA256
                    );
                    bytes.CopyTo(plaintext);
                    return bytes.Length;
                }
            )
            .Verifiable(Times.Once());
        var remoteKey = host.KeyFactory.CreateRsaRemote(
            new KeyMetadata { KeyId = "remote-rsa", Use = SecretKeyUses.Encryption },
            heldRsa.ExportSubjectPublicKeyInfo(),
            new RemoteKeyBinding
            {
                Services = RemoteKeyServices.Create(
                    RemoteKeyProviderNames.AwsKms,
                    isDescribed: true,
                    [new(typeof(IRemoteKeyDecryptor), decryptor.Object)]
                ),
                Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "remote-key-1"),
                Algorithm = new RemoteDecryptionAlgorithm
                {
                    Provider = RemoteKeyProviderNames.AwsKms,
                    Algorithm = "RSA-OAEP-256",
                    SecretType = "rsa",
                    KeySizeBits = 2048,
                    KeySpec = "RSA_2048",
                    EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
                },
            }
        );
        var token = host.Serializer.EncodeMac(
            Hex(CwtTestHost.ClaimsA1),
            new CoseRecipients(
                CoseAlgorithms.HmacSha256,
                [new CoseRecipient(new CoseCredentials(remoteKey, CoseAlgorithms.RsaesOaepSha256))]
            ),
            new CoseEncodingParameters()
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = [remoteKey],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.RsaesOaepSha256],
            }),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(CoseMessageType.Mac, result.Message?.MessageType);
        Assert.Same(remoteKey, result.Message?.Key);
        decryptor.Verify();
    }

    [Fact]
    // See ADR-1742 decision 3.
    public async Task ValidateAsync_EncryptedToAnEcdhSsRecipientWithTheSenderKey_IsValid()
    {
        var result = await ValidateEncryptedToAnEcdhSsRecipientAsync(
            withSenderKey: true,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    // See ADR-1742 decision 3.
    public async Task ValidateAsync_EncryptedToAnEcdhSsRecipientWithoutTheSenderKey_FailsWithDecryptionFailed()
    {
        var result = await ValidateEncryptedToAnEcdhSsRecipientAsync(
            withSenderKey: false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CoseFailureCodes.DecryptionFailed, result.FailureCode);
    }

    private static async ValueTask<CwtValidationResult> ValidateEncryptedToAnEcdhSsRecipientAsync(
        bool withSenderKey,
        CancellationToken cancellationToken
    )
    {
        await using var host = new CwtTestHost();
        using var senderEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var senderMetadata = new KeyMetadata { KeyId = "sender" };
        var sender = host.KeyFactory.CreateEcc(senderMetadata, senderEcdsa);
        var senderPublic = host.KeyFactory.CreateEccPublicKey(senderMetadata, senderEcdsa);
        var recipient = new CoseCredentials(
            host.EcPublicKey("recipient"),
            CoseAlgorithms.EcdhSsHkdf256
        );
        var issuance = Issuance(host, CwtTestHost.StartTime);
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                EncryptionRecipients = new CoseRecipients(
                    CoseAlgorithms.A128Gcm,
                    [new CoseRecipient(recipient) { SenderKey = sender }]
                ),
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [host.EcPrivateKey("recipient")],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhSsHkdf256],
                SenderKeys = withSenderKey ? [senderPublic] : [],
            }),
            CancellationToken.None
        );

        return result;
    }

    [Fact]
    // See ADR-1742 decision 3.
    public async Task ValidateAsync_MacedToAnEcdhSsRecipientWithTheSenderKey_IsValid()
    {
        var result = await ValidateMacedToAnEcdhSsRecipientAsync(
            withSenderKey: true,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    // See ADR-1742 decision 3.
    public async Task ValidateAsync_MacedToAnEcdhSsRecipientWithoutTheSenderKey_FailsWithInvalidSignature()
    {
        var result = await ValidateMacedToAnEcdhSsRecipientAsync(
            withSenderKey: false,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CoseFailureCodes.InvalidSignature, result.FailureCode);
    }

    private static async ValueTask<CwtValidationResult> ValidateMacedToAnEcdhSsRecipientAsync(
        bool withSenderKey,
        CancellationToken cancellationToken
    )
    {
        await using var host = new CwtTestHost(CwtVectors.RfcTime);
        using var senderEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var senderMetadata = new KeyMetadata { KeyId = "sender" };
        var sender = host.KeyFactory.CreateEcc(senderMetadata, senderEcdsa);
        var senderPublic = host.KeyFactory.CreateEccPublicKey(senderMetadata, senderEcdsa);
        var recipient = new CoseCredentials(
            host.EcPublicKey("recipient"),
            CoseAlgorithms.EcdhSsHkdf256
        );
        var token = host.Serializer.EncodeMac(
            Hex(CwtTestHost.ClaimsA1),
            new CoseRecipients(
                CoseAlgorithms.HmacSha256,
                [new CoseRecipient(recipient) { SenderKey = sender }]
            ),
            new CoseEncodingParameters()
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = [host.EcPrivateKey("recipient")],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhSsHkdf256],
                SenderKeys = withSenderKey ? [senderPublic] : [],
            }),
            CancellationToken.None
        );

        return result;
    }

    [Fact]
    public async Task ValidateAsync_TokenSignedWithACertificateChain_IsValid()
    {
        await using var host = new CwtTestHost();
        using var authority = new TestAuthority();
        var token = await IssueWithChainAsync(host, authority, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            ChainPolicy(Anchoring(authority.Root)),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        var key = Assert.IsAssignableFrom<AsymmetricSecretKey>(result.Message?.Key);
        Assert.Equal(authority.Leaf.RawData, key.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task ValidateAsync_TokenWhoseRootIsNotTrusted_ReportsUntrustedCertificate()
    {
        await using var host = new CwtTestHost();
        using var authority = new TestAuthority();
        var token = await IssueWithChainAsync(host, authority, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            ChainPolicy(Anchoring(authority.OtherRoot)),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CoseFailureCodes.UntrustedCertificate, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_PolicyThatTrustsTheSystemStore_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        using var authority = new TestAuthority();
        var policy = Anchoring(authority.Root);
        policy.TrustMode = X509ChainTrustMode.System;

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(host, Hex("A0"), ChainPolicy(policy), CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("The certificate chain policy", exception.Message);
    }

    [Fact]
    public async Task ValidateAsync_PolicyWhoseStoreHoldsNoAnchor_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(host, Hex("A0"), ChainPolicy(policy), CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("The certificate chain policy", exception.Message);
    }

    [Theory]
    [InlineData(X509VerificationFlags.AllowUnknownCertificateAuthority)]
    [InlineData(X509VerificationFlags.IgnoreInvalidBasicConstraints)]
    [InlineData(X509VerificationFlags.IgnoreNotTimeValid)]
    [InlineData(X509VerificationFlags.IgnoreInvalidPolicy)]
    public async Task ValidateAsync_PolicyThatAllowsAFlagThatWeakensTrust_ThrowsArgumentException(
        X509VerificationFlags flag
    )
    {
        await using var host = new CwtTestHost();
        using var authority = new TestAuthority();
        var policy = Anchoring(authority.Root);
        policy.VerificationFlags |= flag;

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(host, Hex("A0"), ChainPolicy(policy), CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("The certificate chain policy", exception.Message);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsRevoked_FailsWithTokenRevoked()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Invalid],
            CancellationToken.None
        );
        var resolver = new CountingStatusListTokenResolver(listToken);
        var check = new CwtTokenStatusCheck(resolver, StatusListTestTokens.ListParameters(host));
        var token = await IssueReferencingAsync(host, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            StatusChecked(host, Issuer, check),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.TokenRevoked, result.FailureCode);
        Assert.Equal(1, resolver.Calls);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenStatusIsValid_ReturnsTheClaims()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Valid],
            CancellationToken.None
        );
        var resolver = new CountingStatusListTokenResolver(listToken);
        var check = new CwtTokenStatusCheck(resolver, StatusListTestTokens.ListParameters(host));
        var token = await IssueReferencingAsync(host, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            StatusChecked(host, Issuer, check),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.NotNull(result.Claims);
        Assert.Equal(Issuer, result.Claims.Issuer);
        Assert.True(result.Claims.Claims.ContainsKey(CwtClaimKeys.Status));
        Assert.Equal(1, resolver.Calls);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenFailsItsOwnRules_FetchesNoStatusList()
    {
        await using var host = new CwtTestHost();
        var resolver = new CountingStatusListTokenResolver([]);
        var check = new CwtTokenStatusCheck(resolver, StatusListTestTokens.ListParameters(host));
        var token = await IssueReferencingAsync(host, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            StatusChecked(host, "coap://other.example", check),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
        Assert.Equal(0, resolver.Calls);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheStatusListParametersNameNoIssuer_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var resolver = new CountingStatusListTokenResolver([]);
        var listParameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [],
            ValidationKeys = [host.EcPublicKey()],
            TokenType = StatusListToken.CwtMediaType,
        };
        var check = new CwtTokenStatusCheck(resolver, listParameters);
        var token = await IssueReferencingAsync(host, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(
                host,
                token,
                StatusChecked(host, Issuer, check),
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("At least one valid issuer must be named", exception.Message);
        Assert.Equal(0, resolver.Calls);
    }

    #endregion

    /// <summary>
    /// Creates the parameters that countersign a token with an ES256 key.
    /// </summary>
    /// <param name="key">The countersigner's key.</param>
    /// <returns>The parameters.</returns>
    private static CwtCountersigningParameters Notarizing(SecretKey key) =>
        new() { Countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256)) };

    /// <summary>
    /// Creates the parameters of <see cref="Parameters"/> that also require a countersignature of the notary's key.
    /// </summary>
    /// <param name="host">The test host whose public key is the notary's.</param>
    /// <param name="standaloneCountersignatures">The standalone countersignatures of the token, or
    /// <see langword="null"/> for none.</param>
    /// <returns>The parameters.</returns>
    private static CwtValidationParameters RequiringNotary(
        CwtTestHost host,
        IReadOnlyList<ReadOnlyMemory<byte>>? standaloneCountersignatures = null
    ) => Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = p.ValidAlgorithms,
            ValidIssuers = p.ValidIssuers,
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = p.ValidationKeys,
            Countersignatures = new CwtCountersignaturePolicy
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [host.EcPublicKey("notary")],
                StandaloneCountersignatures = standaloneCountersignatures ?? [],
            },
        });

    /// <summary>
    /// Issues a token and countersigns it with the notary's key.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="cancellationToken">A token that cancels the issuance.</param>
    /// <returns>The encoded token.</returns>
    private static async ValueTask<byte[]> IssueNotarizedAsync(
        CwtTestHost host,
        CancellationToken cancellationToken
    )
    {
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            cancellationToken
        );
        return await host.Issuer.CountersignAsync(
            token,
            Notarizing(host.EcPrivateKey("notary")),
            cancellationToken
        );
    }

    #region ValidateAsync Countersignature Tests

    [Fact]
    public async Task ValidateAsync_CountersignedByTheNotary_IsValidWithItsResult()
    {
        await using var host = new CwtTestHost();
        var token = await IssueNotarizedAsync(host, CancellationToken.None);

        var result = await ValidateAsync(
            host,
            token,
            RequiringNotary(host),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureCode);
        var countersignature = Assert.Single(result.Countersignatures);
        Assert.True(countersignature.IsVerified);
        Assert.Equal(CoseCountersignatureTarget.Message, countersignature.Target);
    }

    [Fact]
    public async Task ValidateAsync_NotCountersigned_ReportsInvalidCountersignature()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            RequiringNotary(host),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidCountersignature, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_CountersignedByAnotherKey_ReportsInvalidCountersignature()
    {
        await using var host = new CwtTestHost();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var otherKey = host.KeyFactory.CreateEcc(new KeyMetadata { KeyId = "notary" }, ecdsa);
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );
        var countersigned = await host.Issuer.CountersignAsync(
            token,
            Notarizing(otherKey),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            countersigned,
            RequiringNotary(host),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidCountersignature, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_StandaloneCountersignature_IsValid()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );
        var countersignature = await host.Issuer.CountersignStandaloneAsync(
            token,
            Notarizing(host.EcPrivateKey("notary")),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            RequiringNotary(host, [countersignature]),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureCode);
        Assert.True(Assert.Single(result.Countersignatures).IsVerified);
    }

    [Fact]
    public async Task ValidateAsync_StandaloneCountersignatureOfAnotherToken_ReportsInvalidCountersignature()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );
        var otherToken = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime.AddMinutes(1)),
            CancellationToken.None
        );
        var countersignature = await host.Issuer.CountersignStandaloneAsync(
            otherToken,
            Notarizing(host.EcPrivateKey("notary")),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            RequiringNotary(host, [countersignature]),
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidCountersignature, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_FailingCountersignatureBesideOneThatVerifies_IsValidWithBothResults()
    {
        await using var host = new CwtTestHost();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var otherKey = host.KeyFactory.CreateEcc(new KeyMetadata { KeyId = "notary" }, ecdsa);
        var token = await IssueNotarizedAsync(host, CancellationToken.None);
        var otherCountersignature = await host.Issuer.CountersignStandaloneAsync(
            token,
            Notarizing(otherKey),
            CancellationToken.None
        );

        var result = await ValidateAsync(
            host,
            token,
            RequiringNotary(host, [otherCountersignature]),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureCode);
        Assert.Equal(2, result.Countersignatures.Count);
        Assert.True(result.Countersignatures[0].IsVerified);
        Assert.False(result.Countersignatures[1].IsVerified);
    }

    [Fact]
    public async Task ValidateAsync_NotCountersignedAndMissingAClaim_ReportsInvalidCountersignature()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(
            Issuance(host, CwtTestHost.StartTime),
            CancellationToken.None
        );
        var requiring = RequiringNotary(host);
        var claimRequiring = new CwtValidationParameters
        {
            ValidAlgorithms = requiring.ValidAlgorithms,
            ValidIssuers = requiring.ValidIssuers,
            ValidAudiences = requiring.ValidAudiences,
            ValidationKeys = requiring.ValidationKeys,
            RequiredClaims = [CwtClaimKeys.Scope],
        };
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = requiring.ValidAlgorithms,
            ValidIssuers = requiring.ValidIssuers,
            ValidAudiences = requiring.ValidAudiences,
            ValidationKeys = requiring.ValidationKeys,
            RequiredClaims = [CwtClaimKeys.Scope],
            Countersignatures = requiring.Countersignatures,
        };
        var withoutPolicy = await ValidateAsync(
            host,
            token,
            claimRequiring,
            CancellationToken.None
        );
        Assert.Equal(CwtValidationFailureCodes.MissingClaim, withoutPolicy.FailureCode);

        var result = await ValidateAsync(host, token, parameters, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidCountersignature, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_CountersignedWithoutAPolicy_IsValidWithNoResult()
    {
        await using var host = new CwtTestHost();
        var token = await IssueNotarizedAsync(host, CancellationToken.None);

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.True(result.IsValid, result.FailureCode);
        Assert.Empty(result.Countersignatures);
    }

    [Fact]
    public async Task ValidateAsync_WithoutAPolicy_SharesTheEmptyCountersignatureList()
    {
        await using var host = new CwtTestHost();
        var token = await IssueNotarizedAsync(host, CancellationToken.None);

        var first = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);
        var second = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.True(first.IsValid, first.FailureCode);
        Assert.Empty(first.Countersignatures);
        Assert.Same(first.Countersignatures, second.Countersignatures);
    }

    [Fact]
    public async Task ValidateAsync_EncryptedCountersignedToken_ChecksTheEnclosedMessage()
    {
        await using var host = new CwtTestHost();
        var notarized = await IssueNotarizedAsync(host, CancellationToken.None);
        var encrypted = host.Issuer.Encrypt(
            notarized,
            new CwtEncryptionParameters
            {
                Credentials = new CoseCredentials(host.Aes("enc"), CoseAlgorithms.A128Gcm),
            }
        );
        var requiring = RequiringNotary(host);
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = requiring.ValidAlgorithms,
            ValidIssuers = requiring.ValidIssuers,
            ValidAudiences = requiring.ValidAudiences,
            ValidationKeys = requiring.ValidationKeys,
            Countersignatures = requiring.Countersignatures,
            DecryptionKeys = [host.Aes("enc")],
            ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
        };

        var result = await ValidateAsync(host, encrypted, parameters, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureCode);
        Assert.True(Assert.Single(result.Countersignatures).IsVerified);
    }

    [Fact]
    public async Task ValidateAsync_CountersignaturePolicyWithoutAlgorithms_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var parameters = Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = p.ValidAlgorithms,
            ValidIssuers = p.ValidIssuers,
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = p.ValidationKeys,
            Countersignatures = new CwtCountersignaturePolicy
            {
                ValidAlgorithms = [],
                Keys = [host.EcPublicKey("notary")],
            },
        });

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(host, Hex("A0"), parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateAsync_AbbreviatedAlgorithmNotASignature_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var parameters = Parameters(host, p => new CwtValidationParameters
        {
            ValidAlgorithms = p.ValidAlgorithms,
            ValidIssuers = p.ValidIssuers,
            ValidAudiences = p.ValidAudiences,
            ValidationKeys = p.ValidationKeys,
            Countersignatures = new CwtCountersignaturePolicy
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [host.EcPublicKey("notary")],
                AbbreviatedAlgorithm = CoseAlgorithmIdentifiers.HmacSha256,
            },
        });

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(host, Hex("A0"), parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateAsync_StatusListCountersignaturePolicyWithoutAlgorithms_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var resolver = new CountingStatusListTokenResolver([]);
        var listParameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [StatusListTestTokens.ListIssuer],
            ValidationKeys = [host.EcPublicKey()],
            TokenType = StatusListToken.CwtMediaType,
            Countersignatures = new CwtCountersignaturePolicy
            {
                ValidAlgorithms = [],
                Keys = [host.EcPublicKey("notary")],
            },
        };
        var check = new CwtTokenStatusCheck(resolver, listParameters);
        var token = await IssueReferencingAsync(host, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await ValidateAsync(
                host,
                token,
                StatusChecked(host, Issuer, check),
                CancellationToken.None
            )
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "At least one valid countersignature algorithm must be named",
            exception.Message
        );
        Assert.Equal(0, resolver.Calls);
    }

    [Fact]
    public async Task ValidateAsync_PolicyKeysClearedAfterTheCheck_VerifiesWithTheKeysItChecked()
    {
        await using var host = new CwtTestHost();
        var token = await IssueNotarizedAsync(host, CancellationToken.None);
        List<SecretKey> notaryKeys = [host.EcPublicKey("notary")];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            ResolveValidationKeysAsync = (_, _) =>
            {
                notaryKeys.Clear();
                return ValueTask.FromResult<IReadOnlyCollection<SecretKey>>([host.EcPublicKey()]);
            },
            Countersignatures = new CwtCountersignaturePolicy
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = notaryKeys,
            },
        };

        var result = await ValidateAsync(host, token, parameters, CancellationToken.None);

        Assert.Empty(notaryKeys);
        Assert.True(result.IsValid, result.FailureCode);
        Assert.True(Assert.Single(result.Countersignatures).IsVerified);
    }

    [Fact]
    public async Task ValidateAsync_CountersignedTokenWithAnAcceptedStatus_IsValidWithItsCountersignatures()
    {
        await using var host = new CwtTestHost();
        var listToken = await StatusListTestTokens.IssueListAsync(
            host,
            1,
            [TokenStatuses.Valid],
            CancellationToken.None
        );
        var resolver = new CountingStatusListTokenResolver(listToken);
        var statusCheck = new CwtTokenStatusCheck(
            resolver,
            StatusListTestTokens.ListParameters(host)
        );
        var token = await IssueReferencingAsync(host, CancellationToken.None);
        var countersigned = await host.Issuer.CountersignAsync(
            token,
            Notarizing(host.EcPrivateKey("notary")),
            CancellationToken.None
        );
        var requiring = RequiringNotary(host);
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = requiring.ValidAlgorithms,
            ValidIssuers = requiring.ValidIssuers,
            ValidAudiences = requiring.ValidAudiences,
            ValidationKeys = requiring.ValidationKeys,
            Countersignatures = requiring.Countersignatures,
            TokenStatusCheck = statusCheck,
        };

        var result = await ValidateAsync(host, countersigned, parameters, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureCode);
        Assert.True(Assert.Single(result.Countersignatures).IsVerified);
        Assert.Equal(1, resolver.Calls);
    }

    [Fact]
    public async Task ValidateAsync_NotCountersignedTokenWithAStatusCheck_FetchesNoStatusList()
    {
        await using var host = new CwtTestHost();
        var resolver = new CountingStatusListTokenResolver([]);
        var statusCheck = new CwtTokenStatusCheck(
            resolver,
            StatusListTestTokens.ListParameters(host)
        );
        var token = await IssueReferencingAsync(host, CancellationToken.None);
        var requiring = RequiringNotary(host);
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = requiring.ValidAlgorithms,
            ValidIssuers = requiring.ValidIssuers,
            ValidAudiences = requiring.ValidAudiences,
            ValidationKeys = requiring.ValidationKeys,
            Countersignatures = requiring.Countersignatures,
            TokenStatusCheck = statusCheck,
        };

        var result = await ValidateAsync(host, token, parameters, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidCountersignature, result.FailureCode);
        Assert.Equal(0, resolver.Calls);
    }

    #endregion

    /// <summary>
    /// Creates the claims of a token that <see cref="Parameters"/> accepts.
    /// </summary>
    /// <returns>The claims.</returns>
    private static Dictionary<CoseLabel, CoseValue> AcceptedClaims() =>
        new()
        {
            [CwtClaimKeys.Issuer] = CoseValue.FromTextString(Issuer),
            [CwtClaimKeys.Audience] = CoseValue.FromTextString(Audience),
            [CwtClaimKeys.ExpirationTime] = NumericDate(
                CwtTestHost.StartTime + TimeSpan.FromHours(1)
            ),
        };

    /// <summary>
    /// Creates the value of a <c>CWT Claims</c> header parameter that holds one claim.
    /// </summary>
    /// <param name="host">The test host whose serializer encodes the map.</param>
    /// <param name="label">The key of the claim.</param>
    /// <param name="value">The value of the claim.</param>
    /// <returns>The encoded map.</returns>
    private static CoseValue HeaderClaim(CwtTestHost host, CoseLabel label, CoseValue value) =>
        CoseValue.FromEncodedValue(
            host.Serializer.EncodeMap(new Dictionary<CoseLabel, CoseValue> { [label] = value })
        );

    /// <summary>
    /// Signs the claims of <see cref="AcceptedClaims"/> with an ES256 key and the given header parameters.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="encodingParameters">The header parameters of the signed layer.</param>
    /// <param name="cancellationToken">A token that cancels the signing.</param>
    /// <returns>The encoded token.</returns>
    private static ValueTask<byte[]> SignWithHeadersAsync(
        CwtTestHost host,
        CoseEncodingParameters encodingParameters,
        CancellationToken cancellationToken
    ) =>
        host.Serializer.EncodeSign1Async(
            host.Serializer.EncodeMap(AcceptedClaims()),
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            encodingParameters,
            cancellationToken
        );

    #region ValidateAsync Header Claims Tests

    [Fact]
    public async Task ValidateAsync_IssuedHeaderClaims_IsValid()
    {
        await using var host = new CwtTestHost();
        var issuance = Issuance(host, CwtTestHost.StartTime);
        var token = await host.Issuer.IssueAsync(
            new CwtIssuanceParameters
            {
                Credentials = issuance.Credentials,
                Issuer = Issuer,
                Audiences = [Audience],
                ExpiresAt = issuance.ExpiresAt,
                HeaderClaims = [CwtClaimKeys.Issuer, CwtClaimKeys.Audience],
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
        Assert.NotNull(result.Message);
        Assert.True(result.Message.ProtectedHeaders.ContainsKey(CoseHeaderLabels.CwtClaims));
    }

    [Fact]
    public async Task ValidateAsync_CriticalHeaderClaims_IsValid()
    {
        await using var host = new CwtTestHost();
        var token = await SignWithHeadersAsync(
            host,
            new CoseEncodingParameters
            {
                ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.Critical] = CoseValue.FromLabels([
                        CoseHeaderLabels.CwtClaims,
                    ]),
                    [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                        host,
                        CwtClaimKeys.Issuer,
                        CoseValue.FromTextString(Issuer)
                    ),
                },
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_HeaderClaimOfAnotherValue_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var token = await SignWithHeadersAsync(
            host,
            new CoseEncodingParameters
            {
                ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                        host,
                        CwtClaimKeys.Issuer,
                        CoseValue.FromTextString("coap://other.example.com")
                    ),
                },
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_HeaderClaimNotInTheClaimsSet_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var token = await SignWithHeadersAsync(
            host,
            new CoseEncodingParameters
            {
                ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                        host,
                        CwtClaimKeys.Subject,
                        CoseValue.FromTextString("erikw")
                    ),
                },
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_UnprotectedHeaderClaims_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var token = await SignWithHeadersAsync(
            host,
            new CoseEncodingParameters
            {
                UnprotectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                        host,
                        CwtClaimKeys.Issuer,
                        CoseValue.FromTextString(Issuer)
                    ),
                },
            },
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_HeaderClaimOfAnotherValueOnTheEncryptionLayer_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var signed = await SignWithHeadersAsync(
            host,
            new CoseEncodingParameters(),
            CancellationToken.None
        );
        var token = host.Serializer.EncodeEncrypt0(
            signed,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters
            {
                ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                        host,
                        CwtClaimKeys.Issuer,
                        CoseValue.FromTextString("coap://other.example.com")
                    ),
                },
            }
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [key],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            }),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_UnprotectedHeaderClaimsOnTheEncryptionLayer_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var signed = await SignWithHeadersAsync(
            host,
            new CoseEncodingParameters(),
            CancellationToken.None
        );
        var token = host.Serializer.EncodeEncrypt0(
            signed,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters
            {
                UnprotectedHeaders = new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                        host,
                        CwtClaimKeys.Issuer,
                        CoseValue.FromTextString(Issuer)
                    ),
                },
            }
        );

        var result = await ValidateAsync(
            host,
            token,
            Parameters(host, p => new CwtValidationParameters
            {
                ValidAlgorithms = p.ValidAlgorithms,
                ValidIssuers = p.ValidIssuers,
                ValidAudiences = p.ValidAudiences,
                ValidationKeys = p.ValidationKeys,
                DecryptionKeys = [key],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            }),
            CancellationToken.None
        );

        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_UnprotectedHeaderClaimsOnTheSignerOfASignMessage_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var signer = new CoseSigner(new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256))
        {
            UnprotectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                    host,
                    CwtClaimKeys.Issuer,
                    CoseValue.FromTextString(Issuer)
                ),
            },
        };
        var token = await host.Serializer.EncodeSignAsync(
            host.Serializer.EncodeMap(AcceptedClaims()),
            [signer],
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAsync_HeaderClaimOfAnotherValueOnTheSignerOfASignMessage_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var signer = new CoseSigner(new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256))
        {
            ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [CoseHeaderLabels.CwtClaims] = HeaderClaim(
                    host,
                    CwtClaimKeys.Issuer,
                    CoseValue.FromTextString("coap://other.example.com")
                ),
            },
        };
        var token = await host.Serializer.EncodeSignAsync(
            host.Serializer.EncodeMap(AcceptedClaims()),
            [signer],
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var result = await ValidateAsync(host, token, Parameters(host), CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    #endregion

    /// <summary>
    /// A resolver that answers one status list token and counts how often it is asked.
    /// </summary>
    /// <param name="token">The bytes to answer.</param>
    private sealed class CountingStatusListTokenResolver(byte[] token) : IStatusListTokenResolver
    {
        /// <summary>
        /// Gets how many times the resolver has been asked.
        /// </summary>
        public int Calls { get; private set; }

        /// <inheritdoc />
        public ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
            string uri,
            string mediaType,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return ValueTask.FromResult(new ReadOnlyMemory<byte>(token));
        }
    }

    private sealed class TestAuthority : IDisposable
    {
        public TestAuthority()
        {
            var start = CwtTestHost.StartTime;

            using var root = CreateRoot("CN=Test Root", start);
            Root = X509CertificateLoader.LoadCertificate(root.RawData);

            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=Test Leaf", leafKey, HashAlgorithmName.SHA256);
            var serialNumber = RandomNumberGenerator.GetBytes(8);
            using var issued = request.Create(
                root,
                start - TimeSpan.FromDays(1),
                start + TimeSpan.FromDays(1),
                serialNumber
            );
            Leaf = issued.CopyWithPrivateKey(leafKey);

            using var otherRoot = CreateRoot("CN=Other Root", start);
            OtherRoot = X509CertificateLoader.LoadCertificate(otherRoot.RawData);
        }

        /// <summary>
        /// Gets the self-signed root certificate, without its private key.
        /// </summary>
        public X509Certificate2 Root { get; }

        /// <summary>
        /// Gets the end-entity certificate the root issued, with its private key.
        /// </summary>
        public X509Certificate2 Leaf { get; }

        /// <summary>
        /// Gets an unrelated self-signed root certificate, without its private key.
        /// </summary>
        public X509Certificate2 OtherRoot { get; }

        /// <summary>
        /// Creates a signing key that carries the leaf's certificate and the root.
        /// </summary>
        /// <param name="factory">The factory that creates the key.</param>
        /// <returns>The signing key.</returns>
        public SecretKey CreateSigningKey(ISecretKeyFactory factory) =>
            factory.Create(new KeyMetadata(), new X509Certificate2Collection { Leaf, Root });

        public void Dispose()
        {
            Root.Dispose();
            Leaf.Dispose();
            OtherRoot.Dispose();
        }

        private static X509Certificate2 CreateRoot(string subject, DateTimeOffset start)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(true, false, 0, true)
            );
            return request.CreateSelfSigned(
                start - TimeSpan.FromDays(30),
                start + TimeSpan.FromDays(30)
            );
        }
    }
}
