// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Claims;
using NCode.Cwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.SpecificationExamples;

/// <summary>
/// Proves CWT validation against the examples RFC 8392 Appendix A publishes, byte for byte as the RFC gives them: the
/// signed and the MACed CWT validate, the MACed CWT with a floating-point <c>iat</c> authenticates and is refused only
/// for the issuer it lacks, its <c>iat</c> keeps its fraction, and since HMAC is deterministic, authenticating the
/// published claims set again produces the published bytes. The encrypted examples decrypt with AES-CCM-16-64-128, and
/// the signed and encrypted CWT validates. The tests register HMAC 256/64 and AES-CCM-16-64-128, which
/// <c>AddCoseLibrary()</c> leaves to the application.
/// </summary>
public sealed class CwtSpecificationExampleTests
{
    /// <summary>
    /// The issuer of the claims set of RFC 8392 Appendix A.1.
    /// </summary>
    private const string Issuer = "coap://as.example.com";

    /// <summary>
    /// The audience of the claims set of RFC 8392 Appendix A.1.
    /// </summary>
    private const string Audience = "coap://light.example.com";

    /// <summary>
    /// The key identifier of the P-256 key of RFC 8392 Appendix A.2.3.
    /// </summary>
    private const string EcKeyId = "AsymmetricECDSA256";

    /// <summary>
    /// The key identifier of the 256-bit symmetric key of RFC 8392 Appendix A.2.2.
    /// </summary>
    private const string HmacKeyId = "Symmetric256";

    /// <summary>
    /// The CWT tag 61 (RFC 8392 §6) that RFC 8392 Appendix A.4 starts with, in hexadecimal.
    /// </summary>
    private const string CwtTag = "D83D";

    /// <summary>
    /// The claims set of RFC 8392 Appendix A.7, in hexadecimal: the floating-point <c>iat</c> 1443944944.5.
    /// </summary>
    private const string FloatingPointClaims = "A106FB41D584367C200000";

    /// <summary>
    /// Creates a test host at an instant within the lifetime of the examples' claims set, which also registers HMAC
    /// 256/64 and AES-CCM-16-64-128.
    /// </summary>
    /// <returns>The test host.</returns>
    private static CwtTestHost CreateHost() =>
        new(
            CwtVectors.RfcTime,
            [CoseAlgorithms.HmacSha256Truncated64, CoseAlgorithms.AesCcm16Tag64Key128]
        );

    /// <summary>
    /// Creates the 128-bit symmetric key <c>Symmetric128</c> of RFC 8392 Appendix A.2.1.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <returns>The key.</returns>
    private static SecretKey AesKey(CwtTestHost host) =>
        host.KeyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "Symmetric128" },
            CwtTestHost.Hex("231F4C4D4D3051FDC2EC0A3851D5B383")
        );

    /// <summary>
    /// Creates the validation parameters of a MACed example: HMAC 256/64, the issuer and audience of RFC 8392 Appendix
    /// A.1 and the key <c>Symmetric256</c>.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <returns>The validation parameters.</returns>
    private static CwtValidationParameters MacParameters(CwtTestHost host) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256Truncated64],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            ValidationKeys = [host.Hmac(HmacKeyId)],
        };

    #region ValidateAsync Tests

    [Fact]
    public async Task ValidateAsync_SignedExample_IsValid()
    {
        await using var host = CreateHost();
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
            ValidationKeys = [host.EcPublicKey(EcKeyId)],
        };

        var result = await host.Validator.ValidateAsync(
            CwtTestHost.Hex(CwtVectors.Rfc8392A3SignedCwt),
            parameters,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(Issuer, result.Claims?.Issuer);
        Assert.Equal(CoseMessageType.Sign1, result.Message?.MessageType);
    }

    [Fact]
    public async Task ValidateAsync_MacedExample_IsValid()
    {
        await using var host = CreateHost();

        var result = await host.Validator.ValidateAsync(
            CwtTestHost.Hex(CwtVectors.Rfc8392A4MacedCwt),
            MacParameters(host),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(Issuer, result.Claims?.Issuer);
        Assert.Equal(CoseMessageType.Mac0, result.Message?.MessageType);
    }

    [Fact]
    public async Task ValidateAsync_FloatingPointExample_RefusesTheMissingIssuer()
    {
        await using var host = CreateHost();
        var parameters = MacParameters(host);

        var result = await host.Validator.ValidateAsync(
            CwtTestHost.Hex(CwtVectors.Rfc8392A7MacedCwt),
            new CwtValidationParameters
            {
                ValidAlgorithms = parameters.ValidAlgorithms,
                ValidIssuers = parameters.ValidIssuers,
                ValidationKeys = parameters.ValidationKeys,
                RequireExpirationTime = false,
            },
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        Assert.Equal(CwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [AesCcmFact]
    public async Task ValidateAsync_SignedEncryptedExample_IsValid()
    {
        await using var host = CreateHost();

        var result = await host.Validator.ValidateAsync(
            CwtTestHost.Hex(CwtVectors.Rfc8392A6SignedEncryptedCwt),
            new()
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.AesCcm16Tag64Key128],
                ValidIssuers = [Issuer],
                ValidAudiences = [Audience],
                ValidationKeys = [host.EcPublicKey(EcKeyId)],
                DecryptionKeys = [AesKey(host)],
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(Issuer, result.Claims?.Issuer);
        Assert.Equal(CoseMessageType.Sign1, result.Message?.MessageType);
    }

    #endregion

    #region Decrypt Tests

    [AesCcmTheory]
    [InlineData(CwtVectors.Rfc8392A5EncryptedCwt, CwtTestHost.ClaimsA1)]
    [InlineData(CwtVectors.Rfc8392A6SignedEncryptedCwt, CwtVectors.Rfc8392A3SignedCwt)]
    public async Task Decrypt_EncryptedExample_ReturnsTheEnclosedContent(
        string message,
        string content
    )
    {
        await using var host = CreateHost();

        var decrypted = host.Serializer.Decrypt(
            CwtTestHost.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.AesCcm16Tag64Key128],
                Keys = [AesKey(host)],
            }
        );

        Assert.Equal(CwtTestHost.Hex(content), decrypted.Content.ToArray());
    }

    #endregion

    #region Read Tests

    [Fact]
    public async Task Read_FloatingPointExample_KeepsTheFractionOfTheIssuedAt()
    {
        await using var host = CreateHost();
        var verified = host.Serializer.Verify(
            CwtTestHost.Hex(CwtVectors.Rfc8392A7MacedCwt),
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256Truncated64],
                Keys = [host.Hmac(HmacKeyId)],
            }
        );

        var claims = CwtClaimsReader.Read(
            host.Serializer.DecodeMap(verified.Content),
            host.Serializer
        );

        Assert.Equal(DateTimeOffset.UnixEpoch.AddTicks(14439449445000000L), claims.IssuedAt);
    }

    #endregion

    #region EncodeMac0 Tests

    [Theory]
    [InlineData(CwtVectors.Rfc8392A4MacedCwt, CwtTestHost.ClaimsA1, CwtTag)]
    [InlineData(CwtVectors.Rfc8392A7MacedCwt, FloatingPointClaims, "")]
    public async Task EncodeMac0_MacedExample_ProducesThePublishedBytes(
        string message,
        string claims,
        string tag
    )
    {
        await using var host = CreateHost();
        var credentials = new CoseCredentials(
            host.Hmac(HmacKeyId),
            CoseAlgorithms.HmacSha256Truncated64
        );

        var encoded = host.Serializer.EncodeMac0(
            CwtTestHost.Hex(claims),
            credentials,
            new CoseEncodingParameters()
        );

        Assert.Equal(
            message,
            tag + BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
    }

    #endregion
}
