// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Issues an SD-JWT VC signed with the key of a certificate that carries its <c>x5c</c> chain, and verifies it with
/// the chain's key, the credential type and the Type Metadata integrity.
/// </summary>
// See ADR-1647 and ADR-1652.
internal static class SdJwtVcRoundTrip
{
    private const string IssuerUri = "https://issuer.example/vc";
    private const string CredentialType = "https://credentials.example/identity";

    /// <summary>
    /// Issues and verifies the SD-JWT VC.
    /// </summary>
    /// <param name="services">The services that hold the SD-JWT issuer, the SD-JWT verifier, the chain key resolver,
    /// the key factory and the algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the credential verifies against the trust anchor with its credential
    /// type, the subject of its issuer certificate and its disclosed claim; otherwise, <see langword="false"/>.
    /// </returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var issuer = services.GetRequiredService<ISdJwtIssuer>();
        var verifier = services.GetRequiredService<ISdJwtVerifier>();
        var resolver = services.GetRequiredService<IX509ChainKeyResolver>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            return false;

        var now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest(
            "CN=Smoke Root",
            rootKey,
            HashAlgorithmName.SHA256
        );
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest(
            "CN=Smoke Issuer",
            leafKey,
            HashAlgorithmName.SHA256
        );
        var names = new SubjectAlternativeNameBuilder();
        names.AddUri(new Uri(IssuerUri));
        leafRequest.CertificateExtensions.Add(names.Build());
        using var issued = leafRequest.Create(
            root,
            now.AddHours(-1),
            now.AddHours(1),
            [1, 2, 3, 4]
        );
        using var leaf = issued.CopyWithPrivateKey(leafKey);

        using var anchor = X509CertificateLoader.LoadCertificate(root.RawData);
        var certificates = new X509Certificate2Collection { leaf, anchor };
        var signingKey = keyFactory.Create(new KeyMetadata(), certificates);

        var document = SecureEncoding.UTF8.GetBytes($$"""{"vct":"{{CredentialType}}"}""");
        var hash = SHA256.HashData(document);
        var integrity =
            "sha256-" + BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64);
        var claims = $$"""
            {
              "iss": "{{IssuerUri}}",
              "vct": "{{CredentialType}}",
              "vct#integrity": "{{integrity}}",
              "given_name": "Alice"
            }
            """;

        var sdJwt = await issuer.IssueAsync(
            new SdJwtIssuanceParameters
            {
                SigningCredentials = new JoseSigningCredentials(signingKey, es256),
                Claims = JsonElement.Parse(claims),
                DisclosablePaths = ["/given_name"],
                Profile = SdJwtProfiles.SdJwtVc,
                IncludeCertificateChain = true,
            },
            cancellationToken
        );

        var presentation = sdJwt.ToString();
        var result = await verifier.VerifyAsync(
            presentation,
            new SdJwtVerificationParameters
            {
                IssuerJwtParameters = new JwtValidationParameters
                {
                    ValidSignatureAlgorithms = ["ES256"],
                }.UseX509CertificateChain(resolver, [anchor]),
                Profile = SdJwtProfiles.SdJwtVc,
                TypeMetadataDocument = document,
            },
            cancellationToken
        );

        return result.IsValid
            && result.CredentialType == CredentialType
            && result.IssuerCertificateSubject == "CN=Smoke Issuer"
            && result.Claims.GetProperty("given_name").GetString() == "Alice";
    }
}
