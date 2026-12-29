// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.Issuance;

public class DefaultCwtIssuerTests
{
    /// <summary>
    /// Asserts that an encrypted token carries <see cref="CwtTestHost.PartialIv"/> and no <c>IV</c>, and that it
    /// decrypts with a key and <see cref="CwtTestHost.BaseIv"/>.
    /// </summary>
    /// <returns>The decrypted content.</returns>
    private static CoseVerifiedMessage AssertPartialIvDecrypts(
        CwtTestHost host,
        byte[] token,
        SecretKey key,
        IReadOnlyCollection<int> keyDistributionAlgorithms
    )
    {
        var info = host.Serializer.Inspect(token, null);
        Assert.False(info.UnprotectedHeaders.ContainsKey(CoseHeaderLabels.InitializationVector));
        Assert.True(
            info.UnprotectedHeaders[CoseHeaderLabels.PartialInitializationVector]
                .TryGetByteString(out var partialIv)
        );
        Assert.Equal(CwtTestHost.Hex(CwtTestHost.PartialIv), partialIv.ToArray());
        return host.Serializer.Decrypt(
            token,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = keyDistributionAlgorithms,
                Keys = [key],
                BaseIv = CwtTestHost.Hex(CwtTestHost.BaseIv),
            }
        );
    }

    private static CwtIssuanceParameters ExampleParameters(
        CwtTestHost host,
        CoseCredentials? credentials = null
    ) =>
        new()
        {
            Credentials = credentials
                ?? new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = "coap://as.example.com",
            Subject = "erikw",
            Audiences = ["coap://light.example.com"],
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(1444064944),
            NotBefore = DateTimeOffset.FromUnixTimeSeconds(1443944944),
            IssuedAt = DateTimeOffset.FromUnixTimeSeconds(1443944944),
            CwtId = CwtTestHost.Hex("0B71"),
        };

    private static CoseVerifiedMessage VerifyEc(CwtTestHost host, byte[] token) =>
        host.Serializer.Verify(
            token,
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [host.EcPublicKey()],
            }
        );

    /// <summary>
    /// Creates the parameters of a token that an ES256 key signs and that carries the CWT tag.
    /// </summary>
    private static CwtIssuanceParameters TaggedParameters(CwtTestHost host) =>
        new()
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            WriteCwtTag = true,
        };

    /// <summary>
    /// Creates the parameters of a token that an ES256 key signs and an <c>A128GCM</c> key encrypts.
    /// </summary>
    private static CwtIssuanceParameters EncryptedParameters(CwtTestHost host) =>
        new()
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionCredentials = new CoseCredentials(host.Aes("enc"), CoseAlgorithms.A128Gcm),
        };

    /// <summary>
    /// Creates the parameters that encrypt a token with an <c>A128GCM</c> key.
    /// </summary>
    private static CwtEncryptionParameters Encryption(CwtTestHost host) =>
        new() { Credentials = new CoseCredentials(host.Aes("enc"), CoseAlgorithms.A128Gcm) };

    /// <summary>
    /// Creates the parameters that countersign a token with the notary's ES256 key.
    /// </summary>
    private static CwtCountersigningParameters Countersigning(
        CwtTestHost host,
        CoseMessageType? untaggedMessageType = null
    ) =>
        new()
        {
            Countersigner = new CoseSigner(
                new CoseCredentials(host.EcPrivateKey("notary"), CoseAlgorithms.Es256)
            ),
            UntaggedMessageType = untaggedMessageType,
        };

    /// <summary>
    /// Creates the parameters that verify a countersignature of the notary's ES256 key.
    /// </summary>
    private static CoseCountersignatureParameters NotaryParameters(
        CwtTestHost host,
        CoseMessageType? untaggedMessageType = null
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [host.EcPublicKey("notary")],
            UntaggedMessageType = untaggedMessageType,
        };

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

    #region Issue Tests

    [Fact]
    public async Task Issue_SignatureCredentials_ProducesASign1WithTheExampleClaims()
    {
        await using var host = new CwtTestHost();

        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var verified = VerifyEc(host, token);
        Assert.Equal(CoseMessageType.Sign1, verified.MessageType);
        Assert.Equal(CwtTestHost.Hex(CwtTestHost.ClaimsA1), verified.Content.ToArray());
    }

    [Fact]
    public async Task Issue_MacCredentials_ProducesAMac0()
    {
        await using var host = new CwtTestHost();
        var parameters = ExampleParameters(
            host,
            new CoseCredentials(host.Hmac(), CoseAlgorithms.HmacSha256)
        );

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        Assert.Equal(CoseMessageType.Mac0, host.Serializer.Inspect(token, null).MessageType);
    }

    [Fact]
    public async Task Issue_NoIssuedAt_WritesTheCurrentTime()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var claims = host.Serializer.DecodeMap(VerifyEc(host, token).Content);
        Assert.True(claims[CwtClaimKeys.IssuedAt].TryGetInt64(out var issuedAt));
        Assert.Equal(CwtTestHost.StartTime.ToUnixTimeSeconds(), issuedAt);
    }

    [Fact]
    public async Task Issue_SeveralAudiences_WritesAnArray()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Audiences = ["a", "b"],
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var claims = host.Serializer.DecodeMap(VerifyEc(host, token).Content);
        Assert.True(claims[CwtClaimKeys.Audience].TryGetArray(out var audiences));
        Assert.Equal(2, audiences.Count);
    }

    [Fact]
    public async Task Issue_TokenType_WritesTheProtectedTypeHeader()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            TokenType = "application/example+cwt",
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var info = host.Serializer.Inspect(token, null);
        Assert.True(info.ProtectedHeaders[CoseHeaderLabels.Type].TryGetTextString(out var type));
        Assert.Equal("application/example+cwt", type);
    }

    [Fact]
    public async Task Issue_ConfirmationKey_WritesOnlyThePublicKey()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            ConfirmationKey = host.EcPrivateKey("holder"),
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var claims = host.Serializer.DecodeMap(VerifyEc(host, token).Content);
        var confirmation = host.Serializer.DecodeMap(
            claims[CwtClaimKeys.Confirmation].EncodedValue
        );
        var key = host.Serializer.DecodeMap(confirmation[CwtConfirmationKeys.CoseKey].EncodedValue);
        Assert.False(key.ContainsKey(-4));
        Assert.True(key[-2].TryGetByteString(out var x));
        Assert.Equal(CwtTestHost.Hex(CwtTestHost.EcX), x.ToArray());
    }

    [Fact]
    public async Task Issue_EncryptionCredentials_WrapsTheTokenInAnEncrypt0()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionCredentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        Assert.Equal(CoseMessageType.Encrypt0, host.Serializer.Inspect(token, null).MessageType);
        var decrypted = host.Serializer.Decrypt(
            token,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                Keys = [key],
            }
        );
        var inner = host.Serializer.Inspect(decrypted.Content, null);
        Assert.Equal(CoseMessageType.Sign1, inner.MessageType);
        Assert.True(inner.IsTagged);
    }

    [Fact]
    public async Task Issue_EncryptionRecipients_WrapsTheTokenInAnEncrypt()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionRecipients = new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.A128Kw))]
            ),
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        Assert.Equal(CoseMessageType.Encrypt, host.Serializer.Inspect(token, null).MessageType);
        var decrypted = host.Serializer.Decrypt(
            token,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.A128Kw],
                Keys = [key],
            }
        );
        Assert.Equal(
            CoseMessageType.Sign1,
            host.Serializer.Inspect(decrypted.Content, null).MessageType
        );
    }

    [Fact]
    public async Task Issue_WriteCwtTag_PrefixesTag61()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            WriteCwtTag = true,
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        Assert.Equal(
            "D83D",
            BinaryTextEncoding.EncodeToString(token.AsSpan(0, 2), BinaryTextFormat.HexUpper)
        );
        Assert.Equal(
            CoseMessageType.Sign1,
            host.Serializer.Inspect(token.AsMemory(2), null).MessageType
        );
    }

    [Fact]
    public async Task Issue_AdditionalClaimOwnedByATypedMember_Throws()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            AdditionalClaims = new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.ExpirationTime] = CoseValue.FromInt64(1),
            },
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Issue_AdditionalClaim_IsWritten()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            AdditionalClaims = new Dictionary<CoseLabel, CoseValue>
            {
                [CwtClaimKeys.Scope] = CoseValue.FromTextString("read"),
            },
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var claims = host.Serializer.DecodeMap(VerifyEc(host, token).Content);
        Assert.True(claims[CwtClaimKeys.Scope].TryGetTextString(out var scope));
        Assert.Equal("read", scope);
    }

    [Fact]
    public async Task Issue_EncryptionCredentialsWithBaseIvAndPartialIv_EncryptsUnderThePartialIv()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionCredentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            EncryptionBaseIv = CwtTestHost.Hex(CwtTestHost.BaseIv),
            EncryptionPartialIv = CwtTestHost.Hex(CwtTestHost.PartialIv),
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var decrypted = AssertPartialIvDecrypts(host, token, key, []);
        var inner = host.Serializer.Inspect(decrypted.Content, null);
        Assert.Equal(CoseMessageType.Sign1, inner.MessageType);
        Assert.False(
            inner.UnprotectedHeaders.ContainsKey(CoseHeaderLabels.PartialInitializationVector)
        );
    }

    [Fact]
    public async Task Issue_EncryptionRecipientsWithBaseIvAndPartialIv_EncryptsUnderThePartialIv()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionRecipients = new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.A128Kw))]
            ),
            EncryptionBaseIv = CwtTestHost.Hex(CwtTestHost.BaseIv),
            EncryptionPartialIv = CwtTestHost.Hex(CwtTestHost.PartialIv),
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        Assert.Equal(CoseMessageType.Encrypt, host.Serializer.Inspect(token, null).MessageType);
        var decrypted = AssertPartialIvDecrypts(
            host,
            token,
            key,
            [CoseAlgorithmIdentifiers.A128Kw]
        );
        Assert.Equal(
            CoseMessageType.Sign1,
            host.Serializer.Inspect(decrypted.Content, null).MessageType
        );
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task Issue_IvWithoutEncryption_Throws(bool givesBaseIv, bool givesPartialIv)
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionBaseIv = givesBaseIv ? CwtTestHost.Hex(CwtTestHost.BaseIv) : null,
            EncryptionPartialIv = givesPartialIv ? CwtTestHost.Hex(CwtTestHost.PartialIv) : null,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "A Base IV or a Partial IV is given to a token that is not encrypted.",
            exception.Message
        );
    }

    [Fact]
    public async Task Issue_EncryptionPartialIvWithoutBaseIv_Throws()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionCredentials = new CoseCredentials(host.Aes("enc"), CoseAlgorithms.A128Gcm),
            EncryptionPartialIv = CwtTestHost.Hex(CwtTestHost.PartialIv),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task Issue_BothEncryptionCredentialsAndRecipients_Throws()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            EncryptionCredentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            EncryptionRecipients = new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.A128Kw))]
            ),
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Issue_ExpirationBeforeNotBefore_Throws()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            NotBefore = CwtTestHost.StartTime,
            ExpiresAt = CwtTestHost.StartTime - TimeSpan.FromMinutes(1),
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Issue_ExpirationAtTheIssuedAt_Throws()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            IssuedAt = CwtTestHost.StartTime,
            ExpiresAt = CwtTestHost.StartTime,
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Issue_EncryptionAlgorithmAsCredentials_Throws()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.Aes(), CoseAlgorithms.A128Gcm),
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Issue_StatusListReferenceOfARevokedIndex_IsRefusedByTheStatusCheck()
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

    [Fact]
    public async Task Issue_HeaderClaims_WritesThemInTheProtectedCwtClaimsHeader()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = "coap://as.example.com",
            Subject = "erikw",
            Audiences = ["coap://light.example.com"],
            HeaderClaims = [CwtClaimKeys.Issuer, CwtClaimKeys.Subject],
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var info = host.Serializer.Inspect(token, null);
        var headerClaims = host.Serializer.DecodeMap(
            info.ProtectedHeaders[CoseHeaderLabels.CwtClaims].EncodedValue
        );
        Assert.Equal(2, headerClaims.Count);
        Assert.True(headerClaims[CwtClaimKeys.Issuer].TryGetTextString(out var issuer));
        Assert.Equal("coap://as.example.com", issuer);
        Assert.True(headerClaims[CwtClaimKeys.Subject].TryGetTextString(out var subject));
        Assert.Equal("erikw", subject);
    }

    [Fact]
    public async Task Issue_HeaderClaimsWithMacCredentials_WritesThemInTheProtectedCwtClaimsHeader()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.Hmac(), CoseAlgorithms.HmacSha256),
            Issuer = "coap://as.example.com",
            HeaderClaims = [CwtClaimKeys.Issuer],
        };

        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var info = host.Serializer.Inspect(token, null);
        Assert.Equal(CoseMessageType.Mac0, info.MessageType);
        var headerClaims = host.Serializer.DecodeMap(
            info.ProtectedHeaders[CoseHeaderLabels.CwtClaims].EncodedValue
        );
        Assert.True(headerClaims[CwtClaimKeys.Issuer].TryGetTextString(out var issuer));
        Assert.Equal("coap://as.example.com", issuer);
    }

    [Fact]
    public async Task Issue_NoHeaderClaims_WritesNoCwtClaimsHeader()
    {
        await using var host = new CwtTestHost();

        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var info = host.Serializer.Inspect(token, null);
        Assert.False(info.ProtectedHeaders.ContainsKey(CoseHeaderLabels.CwtClaims));
    }

    [Fact]
    public async Task Issue_HeaderClaimTheTokenDoesNotCarry_Throws()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            Issuer = "coap://as.example.com",
            HeaderClaims = [CwtClaimKeys.Scope],
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion

    #region CountersignAsync Tests

    [Fact]
    public async Task CountersignAsync_SignedToken_AddsAVerifiedCountersignature()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var countersigned = await host.Issuer.CountersignAsync(
            token,
            Countersigning(host),
            CancellationToken.None
        );

        var results = host.Serializer.VerifyCountersignatures(
            countersigned,
            NotaryParameters(host)
        );
        var result = Assert.Single(results);
        Assert.True(result.IsVerified, result.FailureCode);
        Assert.Equal(CoseCountersignatureTarget.Message, result.Target);
        Assert.Equal(
            CwtTestHost.Hex(CwtTestHost.ClaimsA1),
            VerifyEc(host, countersigned).Content.ToArray()
        );
    }

    [Fact]
    public async Task CountersignAsync_TokenUnderTheCwtTag_KeepsTheTag()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(TaggedParameters(host), CancellationToken.None);

        var countersigned = await host.Issuer.CountersignAsync(
            token,
            Countersigning(host),
            CancellationToken.None
        );

        Assert.Equal(0xD8, countersigned[0]);
        Assert.Equal(0x3D, countersigned[1]);
        var results = host.Serializer.VerifyCountersignatures(
            countersigned.AsMemory(2),
            NotaryParameters(host)
        );
        Assert.True(Assert.Single(results).IsVerified);
    }

    [Fact]
    public async Task CountersignAsync_MacedToken_AddsAVerifiedCountersignature()
    {
        await using var host = new CwtTestHost();
        var parameters = ExampleParameters(
            host,
            new CoseCredentials(host.Hmac(), CoseAlgorithms.HmacSha256)
        );
        var token = await host.Issuer.IssueAsync(parameters, CancellationToken.None);

        var countersigned = await host.Issuer.CountersignAsync(
            token,
            Countersigning(host),
            CancellationToken.None
        );

        var results = host.Serializer.VerifyCountersignatures(
            countersigned,
            NotaryParameters(host)
        );
        Assert.True(Assert.Single(results).IsVerified);
    }

    [Fact]
    public async Task CountersignAsync_UntaggedMessageOfTheNamedType_AddsAVerifiedCountersignature()
    {
        await using var host = new CwtTestHost();
        var token = await host.Serializer.EncodeSign1Async(
            CwtTestHost.Hex(CwtTestHost.ClaimsA1),
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            new CoseEncodingParameters { OmitTag = true },
            CancellationToken.None
        );

        var countersigned = await host.Issuer.CountersignAsync(
            token,
            Countersigning(host, CoseMessageType.Sign1),
            CancellationToken.None
        );

        var results = host.Serializer.VerifyCountersignatures(
            countersigned,
            NotaryParameters(host, CoseMessageType.Sign1)
        );
        Assert.True(Assert.Single(results).IsVerified);
    }

    [Fact]
    public async Task CountersignAsync_EncryptedToken_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(EncryptedParameters(host), CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.CountersignAsync(token, Countersigning(host), CancellationToken.None)
        );

        Assert.Equal("token", exception.ParamName);
    }

    #endregion

    #region CountersignStandaloneAsync Tests

    [Fact]
    public async Task CountersignStandaloneAsync_TokenUnderTheCwtTag_VerifiesAgainstItsMessage()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(TaggedParameters(host), CancellationToken.None);

        var countersignature = await host.Issuer.CountersignStandaloneAsync(
            token,
            Countersigning(host),
            CancellationToken.None
        );

        Assert.Equal(0xD3, countersignature[0]);
        var result = host.Serializer.VerifyStandaloneCountersignature(
            token.AsMemory(2),
            countersignature,
            CoseCountersignatureTarget.Message,
            NotaryParameters(host)
        );
        Assert.True(result.IsVerified, result.FailureCode);
    }

    [Fact]
    public async Task CountersignStandaloneAsync_EncryptedToken_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(EncryptedParameters(host), CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.CountersignStandaloneAsync(
                token,
                Countersigning(host),
                CancellationToken.None
            )
        );

        Assert.Equal("token", exception.ParamName);
    }

    #endregion

    #region Encrypt Tests

    [Fact]
    public async Task Encrypt_Credentials_EnclosesTheTaggedMessageInAnEncrypt0()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var encrypted = host.Issuer.Encrypt(
            token,
            new CwtEncryptionParameters
            {
                Credentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            }
        );

        Assert.Equal(
            CoseMessageType.Encrypt0,
            host.Serializer.Inspect(encrypted, null).MessageType
        );
        var decrypted = host.Serializer.Decrypt(
            encrypted,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                Keys = [key],
            }
        );
        Assert.Equal(token, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Encrypt_TokenUnderTheCwtTag_KeepsTheTag()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(TaggedParameters(host), CancellationToken.None);

        var encrypted = host.Issuer.Encrypt(token, Encryption(host));

        Assert.Equal(0xD8, encrypted[0]);
        Assert.Equal(0x3D, encrypted[1]);
        Assert.Equal(
            CoseMessageType.Encrypt0,
            host.Serializer.Inspect(encrypted.AsMemory(2), null).MessageType
        );
    }

    [Fact]
    public async Task Encrypt_CountersignedToken_KeepsTheCountersignature()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);
        var countersigned = await host.Issuer.CountersignAsync(
            token,
            Countersigning(host),
            CancellationToken.None
        );

        var encrypted = host.Issuer.Encrypt(countersigned, Encryption(host));

        var decrypted = host.Serializer.Decrypt(
            encrypted,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                Keys = [host.Aes("enc")],
            }
        );
        var results = host.Serializer.VerifyCountersignatures(
            decrypted.Content,
            NotaryParameters(host)
        );
        Assert.True(Assert.Single(results).IsVerified);
    }

    [Fact]
    public async Task Encrypt_EncryptedToken_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(EncryptedParameters(host), CancellationToken.None);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Issuer.Encrypt(token, Encryption(host))
        );

        Assert.Equal("token", exception.ParamName);
        Assert.StartsWith(
            "Only a token whose message is signed or authenticated, not an encrypted one, is encrypted.",
            exception.Message
        );
    }

    [Fact]
    public async Task Encrypt_UntaggedMessage_ThrowsUntaggedMessage()
    {
        await using var host = new CwtTestHost();
        var token = await host.Serializer.EncodeSign1Async(
            CwtTestHost.Hex(CwtTestHost.ClaimsA1),
            new CoseCredentials(host.EcPrivateKey(), CoseAlgorithms.Es256),
            new CoseEncodingParameters { OmitTag = true },
            CancellationToken.None
        );

        var exception = Assert.Throws<CoseException>(() =>
            host.Issuer.Encrypt(token, Encryption(host))
        );

        Assert.Equal(CoseFailureCodes.UntaggedMessage, exception.FailureCode);
    }

    [Fact]
    public async Task Encrypt_NeitherCredentialsNorRecipients_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Issuer.Encrypt(token, new CwtEncryptionParameters())
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "A token is encrypted with credentials or with recipients, and neither",
            exception.Message
        );
    }

    [Fact]
    public async Task Encrypt_BothCredentialsAndRecipients_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);
        var parameters = new CwtEncryptionParameters
        {
            Credentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            Recipients = new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.A128Kw))]
            ),
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Issuer.Encrypt(token, parameters)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "A token is encrypted with credentials or with recipients, not both",
            exception.Message
        );
    }

    [Fact]
    public async Task Encrypt_Recipients_EnclosesTheTaggedMessageInAnEncrypt()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var encrypted = host.Issuer.Encrypt(
            token,
            new CwtEncryptionParameters
            {
                Recipients = new CoseRecipients(
                    CoseAlgorithms.A128Gcm,
                    [new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.A128Kw))]
                ),
            }
        );

        Assert.Equal(CoseMessageType.Encrypt, host.Serializer.Inspect(encrypted, null).MessageType);
        var decrypted = host.Serializer.Decrypt(
            encrypted,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.A128Kw],
                Keys = [key],
            }
        );
        Assert.Equal(token, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Encrypt_EcdhEsRecipient_TheRecipientKeyDecrypts()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);
        var recipient = new CoseCredentials(host.EcPublicKey(), CoseAlgorithms.EcdhEsHkdf256);
        var parameters = new CwtEncryptionParameters
        {
            Recipients = new(CoseAlgorithms.A128Gcm, [new CoseRecipient(recipient)]),
        };

        var encrypted = host.Issuer.Encrypt(token, parameters);

        var decrypted = host.Serializer.Decrypt(
            encrypted,
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
                ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhEsHkdf256],
                Keys = [host.EcPrivateKey()],
            }
        );
        Assert.Equal(token, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Encrypt_BaseIvAndPartialIv_EncryptsUnderThePartialIv()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var encrypted = host.Issuer.Encrypt(
            token,
            new CwtEncryptionParameters
            {
                Credentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                BaseIv = CwtTestHost.Hex(CwtTestHost.BaseIv),
                PartialIv = CwtTestHost.Hex(CwtTestHost.PartialIv),
            }
        );

        var decrypted = AssertPartialIvDecrypts(host, encrypted, key, []);
        Assert.Equal(token, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task Encrypt_PartialIvWithoutBaseIv_ThrowsArgumentException()
    {
        await using var host = new CwtTestHost();
        var key = host.Aes("enc");
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Issuer.Encrypt(
                token,
                new CwtEncryptionParameters
                {
                    Credentials = new CoseCredentials(key, CoseAlgorithms.A128Gcm),
                    PartialIv = CwtTestHost.Hex(CwtTestHost.PartialIv),
                }
            )
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task Encrypt_NullParameters_ThrowsArgumentNullException()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(ExampleParameters(host), CancellationToken.None);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            host.Issuer.Encrypt(token, null!)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Equal("Value cannot be null. (Parameter 'parameters')", exception.Message);
    }

    #endregion
}
