// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// The certificates of the cose-wg Examples repository's <c>x509-examples</c>, as their <c>x5chain</c> of
/// <c>signed-04.json</c> gives them: <c>Alice Lovelace</c>, which the self-signed <c>Sample COSE Certificate
/// Authority</c> issued, each valid from 2020-12-02 to 2053-10-10, and the private key of <c>Alice Lovelace</c> those
/// files publish.
/// </summary>
internal static class SpecificationExampleCertificates
{
    /// <summary>
    /// The DER certificate of <c>Alice Lovelace</c>, whose key usage is digital signature alone.
    /// </summary>
    public const string Alice =
        "308201A930820150A00302010202144E3019548429A2893D04B8EDBA143B8F7D17B276300A06082A8648CE3D040302302C312A30280603550403132153616D706C6520434F534520436572746966696361746520417574686F726974793020170D3230313230323137323732355A180F32303533313031303137323732355A3019311730150603550403130E416C696365204C6F76656C6163653059301306072A8648CE3D020106082A8648CE3D03010703420004863AA7BC0326716AA59DB5BF66CC660D0591D51E4891BC2E6A9BAFF5077D927CAD4EED482A7985BE019E9B1936C16E00190E8BCC48EE12D35FF89F0FC7A099CAA361305F300C0603551D130101FF04023000300F0603551D0F0101FF04050303078000301D0603551D0E041604141151555B01FF3F6DDDF9E5712AD3FF72A2D94D62301F0603551D230418301680141E6FC4D0C0DA004A8427CBBD3FE05A99EA2D2D11300A06082A8648CE3D0403020347003044022038FF9207872BA4D685700774783D35BE5B45AF59265A8567AE952D7182D5CBA00220163A18388EFE6310517385458AB4D3BBF7A0C23D9C87DA1CF378884FBBCDC86C";

    /// <summary>
    /// The DER certificate of the self-signed <c>Sample COSE Certificate Authority</c>.
    /// </summary>
    public const string Authority =
        "3082019E30820145A003020102021414A4957FD506AA2AAFC669A880032E8C95B87624300A06082A8648CE3D040302302C312A30280603550403132153616D706C6520434F534520436572746966696361746520417574686F726974793020170D3230313230323137323333325A180F32303533313031303137323333325A302C312A30280603550403132153616D706C6520434F534520436572746966696361746520417574686F726974793059301306072A8648CE3D020106082A8648CE3D030107034200047B447C98F731337AFBE3BAC96E793AF12865F3BD56B647A1729764191AE111F3161B4D56FA42F26E1B18DD87F9DB42F4C9168E420E2CE5E2D149648EE0EE5FB4A3433041300F0603551D130101FF040530030101FF300F0603551D0F0101FF04050303070600301D0603551D0E041604141E6FC4D0C0DA004A8427CBBD3FE05A99EA2D2D11300A06082A8648CE3D0403020347003044022006F99B3ACE00007BFB717784DDD230013D8CDCA0BABE20EE00039BEA0898A6D402200FFAF9DE61C1B6BD28BF5DDB1A191E63B22EAD4A69468D5222C487D53C33C204";

    /// <summary>
    /// The private key <c>d</c> of the P-256 key <c>Alice Lovelace</c>, which <c>signed-04.json</c> publishes.
    /// </summary>
    private const string AliceD =
        "D42044EB2CD2691E926DA4871CF3529DDEC6B034F824BA5E050D2C702F97C7A5";

    /// <summary>
    /// Creates a chain policy that trusts the example authority alone and checks no revocation.
    /// </summary>
    /// <returns>The new policy.</returns>
    public static X509ChainPolicy CreatePolicy()
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        var authority = X509CertificateLoader.LoadCertificate(CoseTestKeys.Hex(Authority));
        policy.CustomTrustStore.Add(authority);
        return policy;
    }

    /// <summary>
    /// Creates the key <c>Alice Lovelace</c> with its private key, its certificate and the authority's certificate.
    /// </summary>
    /// <param name="factory">The factory that builds the key.</param>
    /// <returns>The new key.</returns>
    public static SecretKey CreateAliceKey(ISecretKeyFactory factory)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(CoseTestKeys.Hex(Alice));
        using var authority = X509CertificateLoader.LoadCertificate(CoseTestKeys.Hex(Authority));
        using var publicKey = certificate.GetECDsaPublicKey()
            ?? throw new InvalidOperationException("The certificate holds no elliptic-curve key.");
        var parameters = publicKey.ExportParameters(false);
        parameters.D = CoseTestKeys.Hex(AliceD);
        using var privateKey = ECDsa.Create(parameters);
        using var withKey = certificate.CopyWithPrivateKey(privateKey);
        return factory.Create(
            new KeyMetadata(),
            new X509Certificate2Collection { withKey, authority }
        );
    }
}
