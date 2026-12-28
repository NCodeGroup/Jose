// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests;

/// <summary>
/// A test certificate authority made in memory, so no private key is checked in: a root, an intermediate the root
/// issues, and end-entity certificates the intermediate issues, each valid around
/// <see cref="CoseTestHost.StartTime"/>.
/// </summary>
public sealed class CoseTestCertificates : IDisposable
{
    /// <summary>
    /// Initializes a new instance of the <see cref="CoseTestCertificates"/> class.
    /// </summary>
    public CoseTestCertificates()
    {
        var start = CoseTestHost.StartTime;

        using var rootWithKey = CreateAuthority("CN=Test Root", start);
        using var intermediateWithKey = CreateAuthority("CN=Test Intermediate", start, rootWithKey);

        Root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);
        Intermediate = X509CertificateLoader.LoadCertificate(intermediateWithKey.RawData);

        Leaf = IssueEc(
            "CN=Test Leaf",
            intermediateWithKey,
            start - TimeSpan.FromDays(1),
            start + TimeSpan.FromDays(1)
        );
        ExpiredLeaf = IssueEc(
            "CN=Test Expired Leaf",
            intermediateWithKey,
            start - TimeSpan.FromDays(10),
            start - TimeSpan.FromDays(2)
        );
        RsaLeaf = IssueRsa(
            "CN=Test Rsa Leaf",
            intermediateWithKey,
            start - TimeSpan.FromDays(1),
            start + TimeSpan.FromDays(1)
        );

        NonRepudiationLeaf = IssueEc(
            "CN=Test Non-Repudiation Leaf",
            intermediateWithKey,
            start - TimeSpan.FromDays(1),
            start + TimeSpan.FromDays(1),
            X509KeyUsageFlags.NonRepudiation
        );

        UnreadableKeyLeaf = IssueUnreadable(
            "CN=Test Unreadable Leaf",
            intermediateWithKey,
            start - TimeSpan.FromDays(1),
            start + TimeSpan.FromDays(1)
        );

        using var selfIssuedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var selfIssuedRequest = new CertificateRequest(
            "CN=Test Self-Issued Leaf",
            selfIssuedKey,
            HashAlgorithmName.SHA256
        );
        SelfIssuedLeaf = selfIssuedRequest.CreateSelfSigned(
            start - TimeSpan.FromDays(1),
            start + TimeSpan.FromDays(1)
        );
    }

    /// <summary>
    /// Gets the self-signed root certificate, without its private key.
    /// </summary>
    public X509Certificate2 Root { get; }

    /// <summary>
    /// Gets the intermediate certificate the root issued, without its private key.
    /// </summary>
    public X509Certificate2 Intermediate { get; }

    /// <summary>
    /// Gets a P-256 end-entity certificate the intermediate issued, with its private key.
    /// </summary>
    public X509Certificate2 Leaf { get; }

    /// <summary>
    /// Gets a P-256 end-entity certificate the intermediate issued, with its private key, that expired before
    /// <see cref="CoseTestHost.StartTime"/>.
    /// </summary>
    public X509Certificate2 ExpiredLeaf { get; }

    /// <summary>
    /// Gets an RSA 2048 end-entity certificate the intermediate issued, with its private key.
    /// </summary>
    public X509Certificate2 RsaLeaf { get; }

    /// <summary>
    /// Gets a P-256 end-entity certificate the intermediate issued, with its private key, whose key usage allows
    /// non-repudiation alone, not digital signatures.
    /// </summary>
    public X509Certificate2 NonRepudiationLeaf { get; }

    /// <summary>
    /// Gets an end-entity certificate the intermediate issued, without a private key, whose public key has an algorithm
    /// no key type reads.
    /// </summary>
    public X509Certificate2 UnreadableKeyLeaf { get; }

    /// <summary>
    /// Gets a self-signed P-256 certificate with its private key, which no chain to the root reaches.
    /// </summary>
    public X509Certificate2 SelfIssuedLeaf { get; }

    /// <summary>
    /// Creates a chain policy that trusts the root alone and checks no revocation.
    /// </summary>
    /// <returns>The new policy.</returns>
    public X509ChainPolicy CreatePolicy()
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(Root);
        return policy;
    }

    /// <summary>
    /// Creates a signing key from <paramref name="leaf"/> and its issuers' certificates.
    /// </summary>
    /// <param name="factory">The factory that builds the key.</param>
    /// <param name="leaf">The end-entity certificate with its private key.</param>
    /// <returns>The new key, carrying the intermediate and the root as its issuers' certificates.</returns>
    public SecretKey CreateSigningKey(ISecretKeyFactory factory, X509Certificate2 leaf)
    {
        var certificates = new X509Certificate2Collection { leaf, Intermediate, Root };
        return factory.Create(new KeyMetadata(), certificates);
    }

    /// <summary>
    /// Gets the DER certificates of the chain of <paramref name="leaf"/>, the end-entity certificate first.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <returns>The DER of <paramref name="leaf"/>, the intermediate and the root.</returns>
    public byte[][] ChainOf(X509Certificate2 leaf) =>
        [leaf.RawData, Intermediate.RawData, Root.RawData];

    /// <inheritdoc />
    public void Dispose()
    {
        Root.Dispose();
        Intermediate.Dispose();
        Leaf.Dispose();
        ExpiredLeaf.Dispose();
        RsaLeaf.Dispose();
        NonRepudiationLeaf.Dispose();
        UnreadableKeyLeaf.Dispose();
        SelfIssuedLeaf.Dispose();
    }

    /// <summary>
    /// Creates a P-256 certification authority certificate with its private key, self-signed or issued by
    /// <paramref name="issuer"/>.
    /// </summary>
    private static X509Certificate2 CreateAuthority(
        string subject,
        DateTimeOffset start,
        X509Certificate2? issuer = null
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true
            )
        );

        if (issuer is null)
        {
            return request.CreateSelfSigned(
                start - TimeSpan.FromDays(30),
                start + TimeSpan.FromDays(30)
            );
        }

        var serialNumber = RandomNumberGenerator.GetBytes(8);
        using var issued = request.Create(
            issuer,
            start - TimeSpan.FromDays(20),
            start + TimeSpan.FromDays(20),
            serialNumber
        );
        return issued.CopyWithPrivateKey(key);
    }

    /// <summary>
    /// Creates a P-256 end-entity certificate that <paramref name="issuer"/> issued, with its private key, and with a
    /// critical key usage extension when <paramref name="keyUsage"/> is given.
    /// </summary>
    private static X509Certificate2 IssueEc(
        string subject,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        X509KeyUsageFlags? keyUsage = null
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        if (keyUsage is { } usage)
            request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));

        var serialNumber = RandomNumberGenerator.GetBytes(8);
        using var issued = request.Create(issuer, notBefore, notAfter, serialNumber);
        return issued.CopyWithPrivateKey(key);
    }

    /// <summary>
    /// Creates an RSA 2048 end-entity certificate that the elliptic-curve <paramref name="issuer"/> issued, with its
    /// private key.
    /// </summary>
    private static X509Certificate2 IssueRsa(
        string subject,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter
    )
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            subject,
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var issuerKey = issuer.GetECDsaPrivateKey()
            ?? throw new InvalidOperationException(
                "The issuer holds no elliptic-curve private key."
            );
        var generator = X509SignatureGenerator.CreateForECDsa(issuerKey);
        var serialNumber = RandomNumberGenerator.GetBytes(8);
        using var issued = request.Create(
            issuer.SubjectName,
            generator,
            notBefore,
            notAfter,
            serialNumber
        );
        return issued.CopyWithPrivateKey(key);
    }

    /// <summary>
    /// Creates an end-entity certificate that the elliptic-curve <paramref name="issuer"/> issued for a public key whose
    /// algorithm, the object identifier <c>1.2.3.4</c>, no key type reads.
    /// </summary>
    private static X509Certificate2 IssueUnreadable(
        string subject,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter
    )
    {
        var publicKey = new PublicKey(
            new Oid("1.2.3.4"),
            new AsnEncodedData(new byte[] { 0x05, 0x00 }),
            new AsnEncodedData(new byte[32])
        );
        var request = new CertificateRequest(
            new X500DistinguishedName(subject),
            publicKey,
            HashAlgorithmName.SHA256
        );
        using var issuerKey = issuer.GetECDsaPrivateKey()
            ?? throw new InvalidOperationException(
                "The issuer holds no elliptic-curve private key."
            );
        var generator = X509SignatureGenerator.CreateForECDsa(issuerKey);
        var serialNumber = RandomNumberGenerator.GetBytes(8);
        return request.Create(issuer.SubjectName, generator, notBefore, notAfter, serialNumber);
    }
}
