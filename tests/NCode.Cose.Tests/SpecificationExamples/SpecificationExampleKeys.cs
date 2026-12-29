// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Creates the keys of the published COSE examples by name, from the key material the cose-wg Examples repository's
/// example files give, so a test row names its key with one of the constants here and the key identifier its example
/// names.
/// </summary>
internal static class SpecificationExampleKeys
{
    /// <summary>
    /// The public P-256 key <c>11</c>.
    /// </summary>
    public const string P256 = "P-256";

    /// <summary>
    /// The public P-384 key <c>P384</c>.
    /// </summary>
    public const string P384 = "P-384";

    /// <summary>
    /// The public P-521 key <c>bilbo.baggins@hobbiton.example</c>.
    /// </summary>
    public const string P521 = "P-521";

    /// <summary>
    /// The public P-256 key <c>Alice Lovelace</c> that the certificates of the X.509 examples hold.
    /// </summary>
    public const string Alice = "Alice";

    /// <summary>
    /// The private Ed448 key <c>ed448</c>.
    /// </summary>
    public const string Ed448 = "Ed448";

    /// <summary>
    /// The private 2048-bit RSA key <c>meriadoc.brandybuck@rsa.example</c>.
    /// </summary>
    public const string Rsa = "RSA";

    /// <summary>
    /// The 128-bit symmetric key <c>our-secret</c> of the AES examples.
    /// </summary>
    public const string Aes128 = "AES-128";

    /// <summary>
    /// The 192-bit symmetric key <c>sec-192</c>.
    /// </summary>
    public const string Aes192 = "AES-192";

    /// <summary>
    /// The 256-bit symmetric key <c>sec-256</c>.
    /// </summary>
    public const string Aes256 = "AES-256";

    /// <summary>
    /// The 256-bit symmetric key <c>our-secret</c> of the HMAC examples, which the AES key wrap examples name
    /// <c>018c0ae5-4d9b-471b-bfd6-eef314bc7037</c>.
    /// </summary>
    public const string Hmac256 = "HMAC-256";

    /// <summary>
    /// The 384-bit symmetric key <c>sec-48</c>.
    /// </summary>
    public const string Hmac384 = "HMAC-384";

    /// <summary>
    /// The 512-bit symmetric key <c>sec-64</c>.
    /// </summary>
    public const string Hmac512 = "HMAC-512";

    /// <summary>
    /// The private P-256 key <c>meriadoc.brandybuck@buckland.example</c> of the ECDH examples.
    /// </summary>
    public const string Meriadoc = "Meriadoc";

    /// <summary>
    /// The private P-521 key <c>bilbo.baggins@hobbiton.example</c> of the ECDH examples.
    /// </summary>
    public const string Bilbo = "Bilbo";

    /// <summary>
    /// The private X25519 key <c>X25519-1</c> of the X25519 examples.
    /// </summary>
    public const string X25519One = "X25519-1";

    /// <summary>
    /// The private X25519 key <c>X25519-bob</c> of the X25519 examples, the recipient of their ECDH-SS example.
    /// </summary>
    public const string X25519Bob = "X25519-bob";

    /// <summary>
    /// The private X25519 key <c>X25519-alice</c> of the X25519 examples, the sender of their ECDH-SS example.
    /// </summary>
    public const string X25519Alice = "X25519-alice";

    /// <summary>
    /// The prefix of a PKCS #8 X25519 private key (RFC 8410) ahead of its 32-byte private key.
    /// </summary>
    private const string X25519Pkcs8Prefix = "302E020100300506032B656E04220420";

    /// <summary>
    /// The <c>x</c> coordinate of the P-256 key <c>meriadoc.brandybuck@buckland.example</c>, which the RFC 9052 C.5.2
    /// tests also name for its public key.
    /// </summary>
    public const string MeriadocX =
        "65EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108DE439C08551D";

    /// <summary>
    /// The <c>y</c> coordinate of the P-256 key <c>meriadoc.brandybuck@buckland.example</c>, which the RFC 9052 C.5.2
    /// tests also name for its public key.
    /// </summary>
    public const string MeriadocY =
        "1E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9EECD0084D19C";

    /// <summary>
    /// The private key of the P-256 key <c>meriadoc.brandybuck@buckland.example</c>.
    /// </summary>
    private const string MeriadocD =
        "AFF907C99F9AD3AAE6C4CDF21122BCE2BD68B5283E6907154AD911840FA208CF";

    /// <summary>
    /// The private key of the P-521 key <c>bilbo.baggins@hobbiton.example</c>, whose coordinates are
    /// <see cref="CoseTestKeys.EcP521X"/> and <see cref="CoseTestKeys.EcP521Y"/>.
    /// </summary>
    private const string BilboD =
        "00085138DDABF5CA975F5860F91A08E91D6D5F9A76AD4018766A476680B55CD339E8AB6C72B5FACDB2A2A50AC25BD086647DD3E2E6E99E84CA2C3609FDF177FEB26D";

    /// <summary>
    /// The private key of the X25519 key <c>X25519-1</c>.
    /// </summary>
    private const string X25519OneD =
        "00A943DAA2E38B2EDBF0DA0434EAAEC6016FE25DCD5ECACBC07DC30300567655";

    /// <summary>
    /// The private key of the X25519 key <c>X25519-bob</c>.
    /// </summary>
    private const string X25519BobD =
        "58AB087E624A8A4B79E17F8B83800EE66F3BB1292618B6FD1C2F8B27FF88E06B";

    /// <summary>
    /// The private key of the X25519 key <c>X25519-alice</c>.
    /// </summary>
    private const string X25519AliceD =
        "70076D0A7318A57D3C16C17251B26645DF4C2F87EBC0992AB177FBA51DB92C6A";

    /// <summary>
    /// The prefix of a PKCS #8 Ed448 private key (RFC 8410) ahead of its 57-byte private key.
    /// </summary>
    private const string Ed448Pkcs8Prefix = "3047020100300506032B6571043B0439";

    /// <summary>
    /// The <c>x</c> coordinate of the P-384 key <c>P384</c>.
    /// </summary>
    private const string P384X =
        "9132723F6292B010619DBE248D698C17B58756C639E7150F81BEE4EB8AC37236AD0A1A19D67BE32A66263E1E524D129C";

    /// <summary>
    /// The <c>y</c> coordinate of the P-384 key <c>P384</c>.
    /// </summary>
    private const string P384Y =
        "98CD3078C554D832AC603C4326410FF61662459B41F1F3DF5DBCC83598FF7C5ED8411CA735679D1C4CB3009397D9EF2C";

    /// <summary>
    /// The <c>x</c> coordinate of the P-256 key <c>Alice Lovelace</c>.
    /// </summary>
    private const string AliceX =
        "863AA7BC0326716AA59DB5BF66CC660D0591D51E4891BC2E6A9BAFF5077D927C";

    /// <summary>
    /// The <c>y</c> coordinate of the P-256 key <c>Alice Lovelace</c>.
    /// </summary>
    private const string AliceY =
        "AD4EED482A7985BE019E9B1936C16E00190E8BCC48EE12D35FF89F0FC7A099CA";

    /// <summary>
    /// The private key of the Ed448 key <c>ed448</c>.
    /// </summary>
    private const string Ed448D =
        "6C82A562CB808D10D632BE89C8513EBF6C929F34DDFA8C9F63C9960EF6E348A3528C8A3FCC2F044E39A3FC5B94492F8F032E7549A20098F95B";

    /// <summary>
    /// The private exponent of the RSA key <c>meriadoc.brandybuck@rsa.example</c>, whose modulus and public exponent
    /// are <see cref="CoseTestKeys.RsaN"/> and <see cref="CoseTestKeys.RsaE"/>.
    /// </summary>
    private const string RsaD =
        "0969FF04FCC1E1647C20402CF3F736D4CAE33F264C1C6EE3252CFCC77CDEF533D700570AC09A50D7646EDFB1F86A13BCABCF00BD659F27813D08843597271838BC46ED4743FE741D9BC38E0BF36D406981C7B81FCE54861CEBFB85AD23A8B4833C1BEE18C05E4E436A869636980646EECB839E4DAF434C9C6DFBF3A55CE1DB73E4902F89384BD6F9ECD3399FB1ED4B83F28D356C8E619F1F0DC96BBE8B75C1812CA58F360259EAEB1D17130C3C0A2715A99BE49898E871F6088A29570DC2FFA0CEFFFA27F1F055CBAABFD8894E0CC24F176E34EBAD32278A466F8A34A685ACC8207D9EC1FCBBD094996DC73C6305FCA31668BE57B1699D0BB456CC8871BFFBCD";

    /// <summary>
    /// The first prime factor of the RSA key <c>meriadoc.brandybuck@rsa.example</c>.
    /// </summary>
    private const string RsaP =
        "F331593E147FD3A3235675F0D36A06E5426F7C5E78E49B2ACD3E268BA50E48ED2A52F3B4FA492D6BCF70EB3F915A716078A113652E3FA4C6D50AF8606C2D2C28ECAF083B712D6CEE1263C1205DA03BBBFA6F5C2D8B1A96194089CACB306C844A832E2B032B5F96A7EAB6CFE1107299013C8B0E9F089BBABBC504DD8BC138BA4B";

    /// <summary>
    /// The second prime factor of the RSA key <c>meriadoc.brandybuck@rsa.example</c>.
    /// </summary>
    private const string RsaQ =
        "C66B5DDCAB7017E14083F2854F61997F35636C86F2F92B172D2555588EE1ED899BA6B6ADEC0A02024B2E78A91C891256A8571E0EFB3BAC3F41724DE036EC8FA0F93E2CFBDDA59C6FF1816EB3DC938D4E45912423F3F34B7E96C39E2E4D65A3DCD6DFD2B4EF527841001272F77855B6D75D40D54BB65BD1DF8538E96EC4DAD60D";

    /// <summary>
    /// The CRT exponent of the first prime factor of the RSA key <c>meriadoc.brandybuck@rsa.example</c>.
    /// </summary>
    private const string RsaDp =
        "1F677CFDBE49EF7B7EA1B8A33BB9D260229F20F1562D373864BEA4DD9D97E5A4F2B53991624CB6D7D836DDBA1CBC102E0405D0EA5CF98CFEBC1E298AD20D5749859EE8B23C604053D1FE1DBF5F37C4DEF66D10FB349E5F49AD82DDB435719DF7BD4EE5F107D5D52FA3E8AD9983B538BAE72591E2C98ACAA75ABED1192DFF7457";

    /// <summary>
    /// The CRT exponent of the second prime factor of the RSA key <c>meriadoc.brandybuck@rsa.example</c>.
    /// </summary>
    private const string RsaDq =
        "2CCC9F13ACCD9146B57755318E3BBE197FA7642090097C162E86485FC75AF173E965D9C7290D1569092A83E9C2DC9BFC5EE3D490935EE4C41F75BC698C5D1B0CC059AE746B95F1DD408CF5BEBC65C038D4F23153C0C7C4DADF1569C890870B5958568ECF755D8C73389DF1C138353A242414F853B0E7C85A0C4D4E3F4949139D";

    /// <summary>
    /// The CRT coefficient of the RSA key <c>meriadoc.brandybuck@rsa.example</c>.
    /// </summary>
    private const string RsaQi =
        "7B6E2406FD03BC75EA22AB94A8D242506A6BBFE36BC8132DBBCE50B8425425062B697AFA180F5685E90E11EB5712D2E6E2B24E2A1E7C75D5940E08301E824470EF38561BE3E9D05F9FCA8E6F69A028A928E85E58212E789BA577B80378D7A995FA6AFEA74BE364661A679F82776C5905F43F7A35692986271E594E1D11F9668D";

    /// <summary>
    /// The value of the 192-bit symmetric key <c>sec-192</c>.
    /// </summary>
    private const string Aes192Value = "0F1E2D3C4B5A69788796A5B4C3D2E1F01F2E3D4C5B6A7988";

    /// <summary>
    /// The value of the 256-bit symmetric key <c>sec-256</c>.
    /// </summary>
    private const string Aes256Value =
        "0F1E2D3C4B5A69788796A5B4C3D2E1F01F2E3D4C5B6A798897A6B5C4D3E2F100";

    /// <summary>
    /// The value of the 384-bit symmetric key <c>sec-48</c>.
    /// </summary>
    private const string Hmac384Value =
        "849B57219DAE48DE646D07DBB533566E976686457C1491BE3A76DCEA6C42718800112233778899AA2122232425262728";

    /// <summary>
    /// The value of the 512-bit symmetric key <c>sec-64</c>.
    /// </summary>
    private const string Hmac512Value =
        "849B57219DAE48DE646D07DBB533566E976686457C1491BE3A76DCEA6C42718800112233778899AA2122232425262728AABBCCDDEEFFA5A6A7A8A9A0B1B2B3B4";

    /// <summary>
    /// Creates an example key.
    /// </summary>
    /// <param name="host">The test host whose key factory and key types create the key.</param>
    /// <param name="name">The key's name, one of the constants of this class.</param>
    /// <param name="keyId">The key identifier the example names, or <c>null</c> for a key without one.</param>
    /// <returns>The key.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="name"/> names no example key.</exception>
    public static SecretKey Create(CoseTestHost host, string name, string? keyId)
    {
        var factory = host.KeyFactory;
        return name switch
        {
            P256 => CoseTestKeys.CreateEcP256(
                factory,
                CoseTestKeys.EcP256X,
                CoseTestKeys.EcP256Y,
                keyId: keyId
            ),
            P384 => CreateEcPublic(factory, ECCurve.NamedCurves.nistP384, P384X, P384Y, keyId),
            P521 => CoseTestKeys.CreateEcP521Public(factory, keyId),
            Alice => CoseTestKeys.CreateEcP256(factory, AliceX, AliceY, keyId: keyId),
            Ed448 => CreateEd448(host, keyId),
            Rsa => CreateRsa(factory, keyId),
            Aes128 => CoseTestKeys.CreateSymmetric(factory, CoseTestKeys.AesKey, keyId),
            Aes192 => CoseTestKeys.CreateSymmetric(factory, Aes192Value, keyId),
            Aes256 => CoseTestKeys.CreateSymmetric(factory, Aes256Value, keyId),
            Hmac256 => CoseTestKeys.CreateSymmetric(factory, CoseTestKeys.HmacKey, keyId),
            Hmac384 => CoseTestKeys.CreateSymmetric(factory, Hmac384Value, keyId),
            Hmac512 => CoseTestKeys.CreateSymmetric(factory, Hmac512Value, keyId),
            Meriadoc => CoseTestKeys.CreateEcP256(factory, MeriadocX, MeriadocY, MeriadocD, keyId),
            Bilbo => CreateEcP521Private(factory, keyId),
            X25519One => CreateX25519(host, X25519OneD, keyId),
            X25519Bob => CreateX25519(host, X25519BobD, keyId),
            X25519Alice => CreateX25519(host, X25519AliceD, keyId),
            _ => throw new ArgumentOutOfRangeException(
                nameof(name),
                name,
                "No example key has this name."
            ),
        };
    }

    /// <summary>
    /// Creates a public elliptic curve key from its coordinates.
    /// </summary>
    /// <param name="factory">The key factory.</param>
    /// <param name="curve">The key's curve.</param>
    /// <param name="x">The <c>x</c> coordinate, in hexadecimal.</param>
    /// <param name="y">The <c>y</c> coordinate, in hexadecimal.</param>
    /// <param name="keyId">The key identifier, or <c>null</c>.</param>
    /// <returns>The key.</returns>
    private static EccSecretKey CreateEcPublic(
        ISecretKeyFactory factory,
        ECCurve curve,
        string x,
        string y,
        string? keyId
    )
    {
        using var key = ECDsa.Create(
            new ECParameters
            {
                Curve = curve,
                Q = new ECPoint { X = CoseTestKeys.Hex(x), Y = CoseTestKeys.Hex(y) },
            }
        );
        return factory.CreateEccPublicKey(new KeyMetadata { KeyId = keyId }, key);
    }

    /// <summary>
    /// Creates the private P-521 key <c>bilbo.baggins@hobbiton.example</c>.
    /// </summary>
    /// <param name="factory">The key factory.</param>
    /// <param name="keyId">The key identifier, or <c>null</c>.</param>
    /// <returns>The key.</returns>
    private static EccSecretKey CreateEcP521Private(ISecretKeyFactory factory, string? keyId)
    {
        using var key = ECDsa.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP521,
                Q = new ECPoint
                {
                    X = CoseTestKeys.Hex(CoseTestKeys.EcP521X),
                    Y = CoseTestKeys.Hex(CoseTestKeys.EcP521Y),
                },
                D = CoseTestKeys.Hex(BilboD),
            }
        );
        return factory.CreateEcc(new KeyMetadata { KeyId = keyId }, key);
    }

    /// <summary>
    /// Creates a private X25519 key through the <c>okp</c> key type, from its PKCS #8 encoding.
    /// </summary>
    /// <param name="host">The test host whose key types create the key.</param>
    /// <param name="d">The 32-byte private key, in hexadecimal.</param>
    /// <param name="keyId">The key identifier, or <c>null</c>.</param>
    /// <returns>The key.</returns>
    private static SecretKey CreateX25519(CoseTestHost host, string d, string? keyId)
    {
        Assert.True(host.SecretKeyTypes.TryGet("okp", out var descriptor));
        return descriptor.DeserializeKeyMaterial(
            new KeyMetadata { KeyId = keyId },
            SecretEncodings.Pkcs8,
            CoseTestKeys.Hex(X25519Pkcs8Prefix + d)
        );
    }

    /// <summary>
    /// Creates the private Ed448 key <c>ed448</c> through the <c>okp</c> key type, from its PKCS #8 encoding.
    /// </summary>
    /// <param name="host">The test host whose key types create the key.</param>
    /// <param name="keyId">The key identifier, or <c>null</c>.</param>
    /// <returns>The key.</returns>
    private static SecretKey CreateEd448(CoseTestHost host, string? keyId)
    {
        Assert.True(host.SecretKeyTypes.TryGet("okp", out var descriptor));
        return descriptor.DeserializeKeyMaterial(
            new KeyMetadata { KeyId = keyId },
            SecretEncodings.Pkcs8,
            CoseTestKeys.Hex(Ed448Pkcs8Prefix + Ed448D)
        );
    }

    /// <summary>
    /// Creates the private RSA key <c>meriadoc.brandybuck@rsa.example</c>.
    /// </summary>
    /// <param name="factory">The key factory.</param>
    /// <param name="keyId">The key identifier, or <c>null</c>.</param>
    /// <returns>The key.</returns>
    private static RsaSecretKey CreateRsa(ISecretKeyFactory factory, string? keyId)
    {
        using var key = RSA.Create();
        key.ImportParameters(
            new RSAParameters
            {
                Modulus = CoseTestKeys.Hex(CoseTestKeys.RsaN),
                Exponent = CoseTestKeys.Hex(CoseTestKeys.RsaE),
                D = CoseTestKeys.Hex(RsaD),
                P = CoseTestKeys.Hex(RsaP),
                Q = CoseTestKeys.Hex(RsaQ),
                DP = CoseTestKeys.Hex(RsaDp),
                DQ = CoseTestKeys.Hex(RsaDq),
                InverseQ = CoseTestKeys.Hex(RsaQi),
            }
        );
        return factory.CreateRsa(new KeyMetadata { KeyId = keyId }, key);
    }
}
