// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Cose.Algorithms;
using NCode.Cose.Messages;
using NCode.Jose;
using NCode.Jose.Algorithms;

namespace NCode.Cose.Tests.Algorithms;

/// <summary>
/// Proves ECDH-ES with HKDF (RFC 9053 §6.3.1) against the intermediates the COSE working group publishes for its
/// ECDH-ES examples (cose-wg/Examples, <c>ecdh-direct-examples</c>, <c>X25519-tests</c> and
/// <c>RFC8152/Appendix_C_3_1.json</c>): the context a recipient encodes, the content key HKDF derives from the shared
/// secret, and the shared secret RFC 9052 Appendix C.3.1's recipient key agrees with its compressed ephemeral key.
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

    private static CoseEcdhAlgorithm CreateAlgorithm(CoseTestHost host) =>
        new(
            "ECDH-ES+HKDF-256",
            HashAlgorithmName.SHA256,
            [.. host.Services.GetServices<IEcdhKeyAgreement>()]
        );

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
        var algorithm = new CoseEcdhAlgorithm("ECDH-ES+HKDF", new HashAlgorithmName(hash), []);
        var protectedBytes = CoseTestKeys.Hex(protectedHex);
        var context = CoseKdfContext.Encode(
            contentAlgorithm,
            keySizeBits,
            protectedBytes,
            new Dictionary<CoseLabel, CoseValue>(),
            new Dictionary<CoseLabel, CoseValue>()
        );
        var sharedSecret = CoseTestKeys.Hex(secretHex);
        var contentKey = new byte[keySizeBits / 8];

        algorithm.DeriveKey(sharedSecret, [], context, contentKey);

        Assert.Equal(CoseTestKeys.Hex(contextHex), context);
        Assert.Equal(CoseTestKeys.Hex(contentKeyHex), contentKey);
    }

    [Fact]
    public async Task TryGetKeyAgreement_Rfc9052C31Recipient_AgreesThePublishedSharedSecret()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateEcP256(host.KeyFactory, MeriadocX, MeriadocY, MeriadocD);
        var ephemeralX = CoseTestKeys.Hex(EphemeralX);
        var ephemeralY = CoseEcPoint.Decompress(1, ephemeralX, yIsOdd: true);
        var ephemeralKey = CoseTestKeys.CreateEcP256(host.KeyFactory, EphemeralX, EphemeralY);

        Assert.True(algorithm.TryGetKeyAgreement(key, out var agreement));
        var sharedSecretSize = agreement.GetSharedSecretSizeBytes(key);
        var sharedSecret = new byte[sharedSecretSize];
        agreement.Agree(key, ephemeralKey, sharedSecret);

        Assert.Equal(CoseTestKeys.Hex(EphemeralY), ephemeralY);
        Assert.Equal(CoseTestKeys.Hex(P256Secret), sharedSecret);
        Assert.True(algorithm.IsKeyCompatible(key));
    }

    [Fact]
    public async Task TryGetKeyAgreement_SymmetricKey_ReturnsFalse()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");

        Assert.False(algorithm.TryGetKeyAgreement(key, out _));
        Assert.False(algorithm.IsKeyCompatible(key));
    }

    [Fact]
    public async Task NewKey_JoseCaller_Throws()
    {
        await using var host = new CoseTestHost();
        var algorithm = CreateAlgorithm(host);
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");
        var header = new Dictionary<string, object>();

        Assert.Throws<JoseException>(() => algorithm.NewKey(key, header, new byte[16]));
        Assert.False(algorithm.SupportsKeyWrapping);
        Assert.Equal(0, algorithm.GetEncryptedContentKeySizeBytes(128, 16));
    }
}
