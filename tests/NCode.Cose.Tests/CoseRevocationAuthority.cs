// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests;

/// <summary>
/// A test certificate authority that serves its revocation list over <c>http</c> on a free loopback port: a root, and
/// two P-256 end-entity certificates with their private keys that name the list, which revokes one of them.
/// </summary>
public sealed class CoseRevocationAuthority : IDisposable
{
    /// <summary>
    /// Issues the certificates and the list, and starts serving the list.
    /// </summary>
    public CoseRevocationAuthority()
    {
        var start = CoseTestHost.StartTime;
        using var portProbe = new TcpListener(IPAddress.Loopback, 0);
        portProbe.Start();
        var prefix = $"http://127.0.0.1:{((IPEndPoint)portProbe.LocalEndpoint).Port}/";
        portProbe.Stop();
        // A new path for each authority, so no list a run before cached is read.
        var listAddress = $"{prefix}{Guid.NewGuid():N}.crl";

        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            "CN=Test Revocation Root",
            rootKey,
            HashAlgorithmName.SHA256
        );
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true
            )
        );
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false)
        );
        using var root = request.CreateSelfSigned(start.AddDays(-30), start.AddDays(30));
        Root = X509CertificateLoader.LoadCertificate(root.RawData);
        Leaf = Issue("CN=Test Revocation Leaf", root, listAddress, start);
        RevokedLeaf = Issue("CN=Test Revoked Leaf", root, listAddress, start);

        var builder = new CertificateRevocationListBuilder();
        builder.AddEntry(
            RevokedLeaf.SerialNumberBytes.Span,
            start.AddHours(-1),
            X509RevocationReason.KeyCompromise
        );
        var list = builder.Build(
            root,
            1,
            start.AddDays(1),
            HashAlgorithmName.SHA256,
            null,
            start.AddDays(-1)
        );

        Listener.Prefixes.Add(prefix);
        Listener.Start();
        _ = ServeAsync(list, CancellationToken.None).AsTask();
    }

    /// <summary>
    /// Gets the self-signed root certificate, without its private key.
    /// </summary>
    public X509Certificate2 Root { get; }

    /// <summary>
    /// Gets an end-entity certificate that the list doesn't revoke.
    /// </summary>
    public X509Certificate2 Leaf { get; }

    /// <summary>
    /// Gets an end-entity certificate that the list revokes.
    /// </summary>
    public X509Certificate2 RevokedLeaf { get; }

    /// <summary>
    /// Gets the listener that serves the list.
    /// </summary>
    private HttpListener Listener { get; } = new();

    /// <summary>
    /// Creates a chain policy that trusts the root alone and checks revocation online.
    /// </summary>
    /// <returns>The new policy.</returns>
    public X509ChainPolicy CreatePolicy()
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(10),
        };
        policy.CustomTrustStore.Add(Root);
        return policy;
    }

    /// <summary>
    /// Creates a signing key from <paramref name="leaf"/> and the root's certificate.
    /// </summary>
    /// <param name="factory">The factory that builds the key.</param>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <returns>The new key.</returns>
    public SecretKey CreateSigningKey(ISecretKeyFactory factory, X509Certificate2 leaf) =>
        factory.Create(new KeyMetadata(), new X509Certificate2Collection { leaf, Root });

    /// <inheritdoc />
    public void Dispose()
    {
        Listener.Close();
        Root.Dispose();
        Leaf.Dispose();
        RevokedLeaf.Dispose();
    }

    /// <summary>
    /// Issues a P-256 end-entity certificate, with its private key, that names the list.
    /// </summary>
    private static X509Certificate2 Issue(
        string subject,
        X509Certificate2 issuer,
        string listAddress,
        DateTimeOffset start
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([listAddress])
        );
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false)
        );
        var serialNumber = RandomNumberGenerator.GetBytes(8);
        using var issued = request.Create(
            issuer,
            start.AddDays(-1),
            start.AddDays(1),
            serialNumber
        );
        return issued.CopyWithPrivateKey(key);
    }

    /// <summary>
    /// Answers each request with the list until <see cref="Dispose"/> closes the listener.
    /// </summary>
    private async ValueTask ServeAsync(byte[] list, CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                var context = await Listener.GetContextAsync();
                context.Response.ContentType = "application/pkix-crl";
                await context.Response.OutputStream.WriteAsync(list, cancellationToken);
                context.Response.Close();
            }
        }
        catch (Exception exception)
            when (exception is HttpListenerException or ObjectDisposedException)
        {
            // The listener closed.
        }
    }
}
