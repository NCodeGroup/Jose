// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Cose.Algorithms;
using NCode.Cose.Messages;
using NCode.Jose;
using NCode.Jose.Algorithms;

namespace NCode.Cose.Tests.Algorithms;

/// <summary>
/// Proves ECDH with HKDF (RFC 9053 §6.3.1 and §6.4.1) against the intermediates the COSE working group publishes for
/// its ECDH examples (cose-wg/Examples, <c>ecdh-direct-examples</c>, <c>ecdh-wrap-examples</c>, <c>X25519-tests</c>
/// and <c>RFC8152/Appendix_C_3_1.json</c>, <c>Appendix_C_3_4.json</c> and <c>Appendix_C_5_4.json</c>): the context a
/// recipient encodes, the key HKDF derives from the shared secret, the content key AES key wrap wraps under it, and the
/// shared secret RFC 9052 Appendix C.3.1's recipient key agrees with its ephemeral key.
/// </summary>
public class CoseEcdhAlgorithmTests
{
    private const string MeriadocX =
        "65EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108DE439C08551D";
    private const string MeriadocY =
        "1E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9EECD0084D19C";
    private const string MeriadocD =
        "AFF907C99F9AD3AAE6C4CDF21122BCE2BD68B5283E6907154AD911840FA208CF";
    private const string EphemeralX =
        "98F50A4FF6C05861C8860D13A638EA56C3F5AD7590BBFBF054E1C7B4D91D6280";
    private const string EphemeralY =
        "F01400B089867804B8E9FC96C3932161F1934F4223069170D924B7E03BF822BB";
    private const string P256Secret =
        "4B31712E096E5F20B4ECF9790FD8CC7C8B7E2C8AD90BDA81CB224F62C0E7B9A6";

    private const string P521Secret256 =
        "016E8DA1F5F19FDEBF29D358D3CDBE5EA8B9178A7AD3F0DB6BEB110002EF597BC67CEC1472FD1079143300176214E2C61300344EBDA4740D0F4A29521011C5DF5F48";

    private const string P521Secret512 =
        "0160609877A8E8E9DED36EF765FD42D1F75AFF205585F0D9EE756CE26ED61C965FD4253025AB54650B1F81D88B331BE6264034EA1B3BCC7F041685CE095936674DF5";

    private const string NotJoseMessage =
        "The 'ECDH-ES+HKDF-256' algorithm runs only through a COSE recipient.";

    private const string NoKeyWrapMessage =
        "The 'ECDH-ES+HKDF-256' algorithm derives the content key itself and wraps no key.";

    private const string WrapP256Secret =
        "EE45F7C389FDB89923CA67C0E0CD29802DEC8F514EB818054BEEDD5DAFA78048";

    private const string WrapSsP256Secret =
        "8CA18423C89DB8842D5FD119F90E98650243AD77848BBBBE146FCFE2E802751D";

    private const string WrapContent = "B2353161740AACF1F7163647984B522A";

    private const string C34Kek = "381C67D48619D8880EAD76D9F793E860";

    private const string C34Wrapped = "41E0D76F579DBD0D936A662D54D8582037DE2E366FDE1C62";

    /// <summary>
    /// Gets the intermediates of the cose-wg <c>ecdh-wrap-examples</c> and RFC 9052 Appendix C.5.4: the key wrap's
    /// identifier and size, the recipient's protected header, the context, the shared secret, the key-encryption key,
    /// the content key and the wrapped content key.
    /// </summary>
    public static TheoryData<
        int,
        int,
        string,
        string,
        string,
        string,
        string,
        string
    > WrapIntermediates { get; } =
        new()
        {
            {
                CoseAlgorithmIdentifiers.A128Kw,
                128,
                "A101381C",
                "842283F6F6F683F6F6F682188044A101381C",
                WrapP256Secret,
                "7C60CB35A78B24DCF40A394395E9E8CD",
                WrapContent,
                "D23BCA11C3F8E35BF6F81412794E159772E946FF4FB31BD1"
            },
            {
                CoseAlgorithmIdentifiers.A192Kw,
                192,
                "A101381D",
                "842383F6F6F683F6F6F68218C044A101381D",
                WrapP256Secret,
                "891EA85B1C85FAF66B3FC9CC3D149F476A63CC59746E637B",
                WrapContent,
                "9A425F9CEE4175EE2966C1FE2462CF0C8E802D3E0FCA3006"
            },
            {
                CoseAlgorithmIdentifiers.A256Kw,
                256,
                "A101381E",
                "842483F6F6F683F6F6F68219010044A101381E",
                "8BED545F07A7F39BD7179403C94E7D9862D0A5630217C289B8B4D953490D6D9E",
                "185E6208B1E0ABEE41FCD0890318FFE5320B5FB2D66B4976F7A51A9493E5B502",
                WrapContent,
                "E00E25B58AEADDE5A475F1D69D2A2C199E5C1F231C5B164A"
            },
            {
                CoseAlgorithmIdentifiers.A128Kw,
                128,
                "A101381F",
                "842283F6F6F683F6F6F682188044A101381F",
                WrapSsP256Secret,
                "3B78DA2BD96DECEB9D4572B101D6461B",
                WrapContent,
                "33CB2D33A9C2A9178284E03D6DCCFFEA4E32D7363BDA50D3"
            },
            {
                CoseAlgorithmIdentifiers.A192Kw,
                192,
                "A1013820",
                "842383F6F6F683F6F6F68218C044A1013820",
                WrapSsP256Secret,
                "99118A23090E360857A91B20A31A239EB89183D55535FD5F",
                WrapContent,
                "FB271774C7AD02BCE547EE7170CE02A2E2BD493EEAEB5641"
            },
            {
                CoseAlgorithmIdentifiers.A256Kw,
                256,
                "A1013821",
                "842483F6F6F683F6F6F68219010044A1013821",
                WrapSsP256Secret,
                "7EACAA8F388AA56382E0CAB617F1636B9EAC857DEDC5123DD26781BD7BA0F5A4",
                WrapContent,
                "008C801E1FC95BE6DD8B3AF3C5B7226470AF28549060B598"
            },
            {
                CoseAlgorithmIdentifiers.A128Kw,
                128,
                "A101381C",
                "842283F6F6F683F6F6F682188044A101381C",
                "00C70F447648E5585E4D3E8116F9ED23CB53BD0CC081ACF568BBB3920537F7401AEC3625A4512ACBD41C9553E5F33CCB93E49625354ADD91378DF9F6E790F51CCB1F",
                "0208A883C9E5449367265D838B910235",
                WrapContent,
                "AD60C775300EFF4994D954D7BC02B322375B91CFAF2B60DC"
            },
            {
                CoseAlgorithmIdentifiers.A128Kw,
                128,
                "A101381C",
                "842283F6F6F683F6F6F682188044A101381C",
                "000624B09A73EAD64AE07C0EBDA18126F02C80720DA239C8643198DBC1A10F967E5183D915678503CB78808F831AED26FF7D0F1E638AC58CD398E2AD00AC8A9B56E6",
                "5616902BF2724077A3EC013EAE1E98E5",
                "2B7459201E5046E33FDB514C5E14A1B01D9893F8936335F821FCB1AFF450B226",
                "339BC4F79984CDC6B3E6CE5F315A4C7D2B0AC466FCEA69E8C07DFBCA5BB1F661BC5F8E0DF9E3EFF5"
            },
        };

    private static CoseEcdhAlgorithm CreateAlgorithm(CoseTestHost host)
    {
        var keyAgreements = host.Services.GetServices<IEcdhKeyAgreement>();
        return new("ECDH-ES+HKDF-256", HashAlgorithmName.SHA256, [.. keyAgreements]);
    }

    private static CoseEcdhAlgorithm CreateKeyWrapAlgorithm(CoseTestHost host, int keySizeBits)
    {
        var (identifier, name) = keySizeBits switch
        {
            128 => (CoseAlgorithmIdentifiers.A128Kw, AlgorithmNames.KeyManagement.Aes128),
            192 => (CoseAlgorithmIdentifiers.A192Kw, AlgorithmNames.KeyManagement.Aes192),
            _ => (CoseAlgorithmIdentifiers.A256Kw, AlgorithmNames.KeyManagement.Aes256),
        };
        var keyWrap = new CoseEcdhKeyWrap(identifier, name, keySizeBits);
        var collection = host
            .Services.GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        Assert.True(
            collection.TryGetAlgorithm<KeyManagementAlgorithm>(
                AlgorithmType.KeyManagement,
                name,
                out var keyWrapAlgorithm
            )
        );
        var keyAgreements = host.Services.GetServices<IEcdhKeyAgreement>();
        return new(
            "ECDH-ES+HKDF-256+" + name,
            HashAlgorithmName.SHA256,
            [.. keyAgreements],
            keyWrap,
            keyWrapAlgorithm
        );
    }

    #region DeriveKey Tests

    [Theory]
    [InlineData(
        "SHA256",
        1,
        128,
        "A1013818",
        "840183F6F6F683F6F6F682188044A1013818",
        P256Secret,
        "56074D506729CA40C4B4FE50C6439893"
    )]
    [InlineData(
        "SHA256",
        3,
        256,
        "A1013818",
        "840383F6F6F683F6F6F68219010044A1013818",
        P256Secret,
        "29CAA7326B683A73C98777707866D8838A3ADC3E3F46C180C54C5AAF01F1CC0C"
    )]
    [InlineData(
        "SHA512",
        1,
        128,
        "A1013819",
        "840183F6F6F683F6F6F682188044A1013819",
        P256Secret,
        "7EC6DB8FF17E392A6CB51579F8443976"
    )]
    [InlineData(
        "SHA512",
        3,
        256,
        "A1013819",
        "840383F6F6F683F6F6F68219010044A1013819",
        P256Secret,
        "4684AD00BE06914F7B74EE11F70E448D9192EE740182A674A665D7B4692A3EEB"
    )]
    [InlineData(
        "SHA256",
        1,
        128,
        "A1013818",
        "840183F6F6F683F6F6F682188044A1013818",
        P521Secret256,
        "31D3ED9B92E9AC877FDBE347D99F1CD7"
    )]
    [InlineData(
        "SHA512",
        1,
        128,
        "A1013819",
        "840183F6F6F683F6F6F682188044A1013819",
        P521Secret512,
        "4305A0DB93F7430FB33C4C3F242F71E7"
    )]
    [InlineData(
        "SHA256",
        1,
        128,
        "A1013818",
        "840183F6F6F683F6F6F682188044A1013818",
        "C2E9009387087408523B5603D1BA5245FD95758D656C4440A82C34DB45CD0D5E",
        "52291DE41342AC0AC2E31867A1423ACB"
    )]
    public void DeriveKey_CoseWgIntermediates_DerivesThePublishedContentKey(
        string hash,
        int contentAlgorithm,
        int keySizeBits,
        string protectedHex,
        string contextHex,
        string secretHex,
        string contentKeyHex
    )
    {
        var hashAlgorithmName = new HashAlgorithmName(hash);
        var algorithm = new CoseEcdhAlgorithm("ECDH-ES+HKDF", hashAlgorithmName, []);
        var protectedBytes = CoseTestKeys.Hex(protectedHex);
        var expectedContext = CoseTestKeys.Hex(contextHex);
        var expectedContentKey = CoseTestKeys.Hex(contentKeyHex);
        var sharedSecret = CoseTestKeys.Hex(secretHex);
        var empty = new Dictionary<CoseLabel, CoseValue>();
        var context = CoseKdfContext.Encode(
            contentAlgorithm,
            keySizeBits,
            protectedBytes,
            empty,
            empty
        );
        var contentKey = new byte[keySizeBits / 8];

        algorithm.DeriveKey(sharedSecret, [], context, contentKey);

        Assert.Equal(expectedContext, context);
        Assert.Equal(expectedContentKey, contentKey);
    }

    #endregion

    #region TryGetKeyAgreement Tests

    [Fact]
    public async Task TryGetKeyAgreement_Rfc9052C31Recipient_AgreesThePublishedSharedSecret()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateEcP256(host.KeyFactory, MeriadocX, MeriadocY, MeriadocD);
        var ephemeralKey = CoseTestKeys.CreateEcP256(host.KeyFactory, EphemeralX, EphemeralY);
        var expected = CoseTestKeys.Hex(P256Secret);

        var found = algorithm.TryGetKeyAgreement(key, out var agreement);

        Assert.True(found);
        Assert.NotNull(agreement);
        var sharedSecretSize = agreement.GetSharedSecretSizeBytes(key);
        var sharedSecret = new byte[sharedSecretSize];
        agreement.Agree(key, ephemeralKey, sharedSecret);
        Assert.Equal(expected, sharedSecret);
    }

    [Fact]
    public async Task TryGetKeyAgreement_SymmetricKey_ReturnsFalse()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");

        var found = algorithm.TryGetKeyAgreement(key, out _);

        Assert.False(found);
    }

    [Fact]
    public async Task TryGetKeyAgreement_TwoKeyAgreementsAcceptTheKey_ReturnsFalse()
    {
        await using var host = new CoseTestHost();
        var keyAgreements = host.Services.GetServices<IEcdhKeyAgreement>().ToArray();
        var algorithm = new CoseEcdhAlgorithm(
            "ECDH-ES+HKDF-256",
            HashAlgorithmName.SHA256,
            [.. keyAgreements, .. keyAgreements]
        );
        var key = CoseTestKeys.CreateEcP256(host.KeyFactory, MeriadocX, MeriadocY, MeriadocD);

        var found = algorithm.TryGetKeyAgreement(key, out _);

        Assert.False(found);
    }

    [Fact]
    public void TryGetKeyAgreement_NullKey_Throws()
    {
        var algorithm = new CoseEcdhAlgorithm("ECDH-ES+HKDF-256", HashAlgorithmName.SHA256, []);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            algorithm.TryGetKeyAgreement(null!, out _)
        );

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    #region IsKeyCompatible Tests

    [Fact]
    public async Task IsKeyCompatible_EcKey_ReturnsTrue()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateEcP256(host.KeyFactory, MeriadocX, MeriadocY, MeriadocD);

        var compatible = algorithm.IsKeyCompatible(key);

        Assert.True(compatible);
    }

    [Fact]
    public async Task IsKeyCompatible_SymmetricKey_ReturnsFalse()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");

        var compatible = algorithm.IsKeyCompatible(key);

        Assert.False(compatible);
    }

    #endregion

    #region NewKey Tests

    [Fact]
    public async Task NewKey_JoseCaller_ThrowsJoseException()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");
        var header = new Dictionary<string, object>();
        var contentKey = new byte[16];

        var exception = Assert.Throws<JoseException>(() =>
            algorithm.NewKey(key, header, contentKey)
        );

        Assert.Equal(NotJoseMessage, exception.Message);
    }

    #endregion

    #region WrapKey Tests

    [Fact]
    public async Task WrapKey_JoseCaller_ThrowsJoseException()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");
        var header = new Dictionary<string, object>();
        var writer = new ArrayBufferWriter<byte>();

        var exception = Assert.Throws<JoseException>(() =>
            algorithm.WrapKey(key, header, new byte[16], writer)
        );

        Assert.Equal(NotJoseMessage, exception.Message);
    }

    #endregion

    #region WrapNewKey Tests

    [Fact]
    public async Task WrapNewKey_JoseCaller_ThrowsJoseException()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");
        var header = new Dictionary<string, object>();
        var writer = new ArrayBufferWriter<byte>();

        var exception = Assert.Throws<JoseException>(() =>
            algorithm.WrapNewKey(key, header, new byte[16], writer)
        );

        Assert.Equal(NotJoseMessage, exception.Message);
    }

    #endregion

    #region TryUnwrapKey Tests

    [Fact]
    public async Task TryUnwrapKey_JoseCaller_ThrowsJoseException()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");
        var header = JsonElement.Parse("{}");

        var exception = Assert.Throws<JoseException>(() =>
            algorithm.TryUnwrapKey(key, header, new byte[16], new byte[16], out _)
        );

        Assert.Equal(NotJoseMessage, exception.Message);
    }

    #endregion

    #region SupportsKeyWrapping Property Tests

    [Fact]
    public void SupportsKeyWrapping_Direct_IsFalse()
    {
        var algorithm = new CoseEcdhAlgorithm("ECDH-ES+HKDF-256", HashAlgorithmName.SHA256, []);

        Assert.False(algorithm.SupportsKeyWrapping);
    }

    [Fact]
    public async Task SupportsKeyWrapping_KeyWrap_IsTrue()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);

        Assert.True(algorithm.SupportsKeyWrapping);
    }

    #endregion

    #region Constructor Tests

    [Fact]
    public async Task Constructor_KeyWrapWithoutItsAlgorithm_ThrowsArgumentException()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<ArgumentException>(() =>
            new CoseEcdhAlgorithm(
                "ECDH-ES+HKDF-256+A128KW",
                HashAlgorithmName.SHA256,
                [],
                new CoseEcdhKeyWrap(
                    CoseAlgorithmIdentifiers.A128Kw,
                    AlgorithmNames.KeyManagement.Aes128,
                    128
                )
            )
        );

        Assert.Equal("keyWrapAlgorithm", exception.ParamName);
    }

    #endregion

    #region GetLegalCekByteSizes Tests

    [Fact]
    public void GetLegalCekByteSizes_Direct_ReturnsOneToSixtyFourBytes()
    {
        var algorithm = new CoseEcdhAlgorithm("ECDH-ES+HKDF-256", HashAlgorithmName.SHA256, []);

        var sizes = Assert.Single(algorithm.GetLegalCekByteSizes(128));

        Assert.Equal(1, sizes.MinSize);
        Assert.Equal(64, sizes.MaxSize);
        Assert.Equal(1, sizes.SkipSize);
    }

    [Fact]
    public async Task GetLegalCekByteSizes_KeyWrap_ReturnsTheAesKeyWrapSizes()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);
        Assert.True(
            host.Services.GetRequiredService<IAlgorithmCollectionProvider>()
                .Collection.TryGetAlgorithm<KeyManagementAlgorithm>(
                    AlgorithmType.KeyManagement,
                    AlgorithmNames.KeyManagement.Aes128,
                    out var aesKeyWrap
                )
        );

        var sizes = Assert.Single(algorithm.GetLegalCekByteSizes(128));
        var expected = Assert.Single(aesKeyWrap.GetLegalCekByteSizes(128));

        Assert.Equal(expected.MinSize, sizes.MinSize);
        Assert.Equal(expected.MaxSize, sizes.MaxSize);
        Assert.Equal(expected.SkipSize, sizes.SkipSize);
    }

    #endregion

    #region GetEncryptedContentKeySizeBytes Tests

    [Fact]
    public void GetEncryptedContentKeySizeBytes_Direct_ReturnsZero()
    {
        var algorithm = new CoseEcdhAlgorithm("ECDH-ES+HKDF-256", HashAlgorithmName.SHA256, []);

        var size = algorithm.GetEncryptedContentKeySizeBytes(128, 16);

        Assert.Equal(0, size);
    }

    [Fact]
    public async Task GetEncryptedContentKeySizeBytes_KeyWrap_ReturnsTheWrappedSize()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);

        var size = algorithm.GetEncryptedContentKeySizeBytes(128, 16);

        Assert.Equal(24, size);
    }

    #endregion

    #region WrapContentKey Tests

    [Theory]
    [MemberData(nameof(WrapIntermediates))]
    public async Task WrapContentKey_CoseWgIntermediates_WrapsThePublishedContentKey(
        int keyWrapIdentifier,
        int keySizeBits,
        string protectedHex,
        string contextHex,
        string secretHex,
        string kekHex,
        string contentHex,
        string wrappedHex
    )
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, keySizeBits);
        var protectedBytes = CoseTestKeys.Hex(protectedHex);
        var empty = new Dictionary<CoseLabel, CoseValue>();
        var context = CoseKdfContext.Encode(
            keyWrapIdentifier,
            keySizeBits,
            protectedBytes,
            empty,
            empty
        );
        var kek = new byte[keySizeBits / 8];
        algorithm.DeriveKey(CoseTestKeys.Hex(secretHex), [], context, kek);
        var writer = new ArrayBufferWriter<byte>();

        algorithm.WrapContentKey(host.KeyFactory, kek, CoseTestKeys.Hex(contentHex), writer);

        Assert.Equal(CoseTestKeys.Hex(contextHex), context);
        Assert.Equal(CoseTestKeys.Hex(kekHex), kek);
        Assert.Equal(CoseTestKeys.Hex(wrappedHex), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task WrapContentKey_Rfc9052C34PartyUNonce_WrapsThePublishedContentKey()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.PartyUNonce] = CoseValue.FromByteString([0x01, 0x01]),
        };
        var protectedBytes = CoseTestKeys.Hex("A101381F");
        var empty = new Dictionary<CoseLabel, CoseValue>();
        var context = CoseKdfContext.Encode(
            CoseAlgorithmIdentifiers.A128Kw,
            128,
            protectedBytes,
            empty,
            unprotected
        );
        var kek = new byte[16];
        algorithm.DeriveKey(CoseTestKeys.Hex(P256Secret), [], context, kek);
        var writer = new ArrayBufferWriter<byte>();

        algorithm.WrapContentKey(host.KeyFactory, kek, CoseTestKeys.Hex(WrapContent), writer);

        Assert.Equal(CoseTestKeys.Hex("842283F6420101F683F6F6F682188044A101381F"), context);
        Assert.Equal(CoseTestKeys.Hex(C34Kek), kek);
        Assert.Equal(CoseTestKeys.Hex(C34Wrapped), writer.WrittenSpan.ToArray());
    }

    [Fact]
    public async Task WrapContentKey_Direct_ThrowsInvalidOperationException()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var writer = new ArrayBufferWriter<byte>();

        var exception = Assert.Throws<InvalidOperationException>(() =>
            algorithm.WrapContentKey(host.KeyFactory, new byte[16], new byte[16], writer)
        );

        Assert.Equal(NoKeyWrapMessage, exception.Message);
    }

    [Fact]
    public async Task WrapContentKey_NullKeyFactory_Throws()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);
        var writer = new ArrayBufferWriter<byte>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            algorithm.WrapContentKey(null!, new byte[16], new byte[16], writer)
        );

        Assert.Equal("keyFactory", exception.ParamName);
    }

    [Fact]
    public async Task WrapContentKey_NullWriter_Throws()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            algorithm.WrapContentKey(host.KeyFactory, new byte[16], new byte[16], null!)
        );

        Assert.Equal("encryptedContentKeyWriter", exception.ParamName);
    }

    #endregion

    #region TryUnwrapContentKey Tests

    [Theory]
    [MemberData(nameof(WrapIntermediates))]
    public async Task TryUnwrapContentKey_CoseWgIntermediates_UnwrapsThePublishedContentKey(
        int keyWrapIdentifier,
        int keySizeBits,
        string protectedHex,
        string contextHex,
        string secretHex,
        string kekHex,
        string contentHex,
        string wrappedHex
    )
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, keySizeBits);
        var protectedBytes = CoseTestKeys.Hex(protectedHex);
        var empty = new Dictionary<CoseLabel, CoseValue>();
        var context = CoseKdfContext.Encode(
            keyWrapIdentifier,
            keySizeBits,
            protectedBytes,
            empty,
            empty
        );
        var kek = new byte[keySizeBits / 8];
        algorithm.DeriveKey(CoseTestKeys.Hex(secretHex), [], context, kek);
        var expected = CoseTestKeys.Hex(contentHex);
        var contentKey = new byte[expected.Length];

        var unwrapped = algorithm.TryUnwrapContentKey(
            host.KeyFactory,
            kek,
            CoseTestKeys.Hex(wrappedHex),
            contentKey,
            out var bytesWritten
        );

        Assert.True(unwrapped);
        Assert.Equal(CoseTestKeys.Hex(contextHex), context);
        Assert.Equal(CoseTestKeys.Hex(kekHex), kek);
        Assert.Equal(expected.Length, bytesWritten);
        Assert.Equal(expected, contentKey);
    }

    [Fact]
    public async Task TryUnwrapContentKey_Rfc9052C34_UnwrapsThePublishedContentKey()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);
        var expected = CoseTestKeys.Hex(WrapContent);
        var contentKey = new byte[16];

        var unwrapped = algorithm.TryUnwrapContentKey(
            host.KeyFactory,
            CoseTestKeys.Hex(C34Kek),
            CoseTestKeys.Hex(C34Wrapped),
            contentKey,
            out var bytesWritten
        );

        Assert.True(unwrapped);
        Assert.Equal(16, bytesWritten);
        Assert.Equal(expected, contentKey);
    }

    [Fact]
    public async Task TryUnwrapContentKey_TamperedContentKey_ThrowsJoseEncryptionException()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);
        var wrapped = CoseTestKeys.Hex(C34Wrapped);
        wrapped[^1] ^= 0x01;
        var contentKey = new byte[16];

        Assert.Throws<JoseEncryptionException>(() =>
            algorithm.TryUnwrapContentKey(
                host.KeyFactory,
                CoseTestKeys.Hex(C34Kek),
                wrapped,
                contentKey,
                out _
            )
        );
    }

    [Fact]
    public async Task TryUnwrapContentKey_DestinationTooSmall_ReturnsFalse()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);
        var contentKey = new byte[8];

        var unwrapped = algorithm.TryUnwrapContentKey(
            host.KeyFactory,
            CoseTestKeys.Hex(C34Kek),
            CoseTestKeys.Hex(C34Wrapped),
            contentKey,
            out var bytesWritten
        );

        Assert.False(unwrapped);
        Assert.Equal(0, bytesWritten);
    }

    [Fact]
    public async Task TryUnwrapContentKey_Direct_ThrowsInvalidOperationException()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var contentKey = new byte[16];

        var exception = Assert.Throws<InvalidOperationException>(() =>
            algorithm.TryUnwrapContentKey(
                host.KeyFactory,
                new byte[16],
                new byte[24],
                contentKey,
                out _
            )
        );

        Assert.Equal(NoKeyWrapMessage, exception.Message);
    }

    [Fact]
    public async Task TryUnwrapContentKey_NullKeyFactory_Throws()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateKeyWrapAlgorithm(host, 128);
        var contentKey = new byte[16];

        var exception = Assert.Throws<ArgumentNullException>(() =>
            algorithm.TryUnwrapContentKey(null!, new byte[16], new byte[24], contentKey, out _)
        );

        Assert.Equal("keyFactory", exception.ParamName);
    }

    #endregion
}
