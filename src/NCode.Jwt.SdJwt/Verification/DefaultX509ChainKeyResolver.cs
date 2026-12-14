// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// Provides the default implementation of <see cref="IX509ChainKeyResolver"/>, which builds the chain as the COSE
/// package's certificate resolver does: to the caller's anchors alone, without downloading a certificate, offline
/// first and then with the caller's revocation mode, which may fetch revocation data, and with at most ten
/// certificates.
/// </summary>
/// <param name="keyFactory">The factory that builds the key of the end-entity certificate.</param>
/// <param name="timeProvider">The clock that gives the time the chain is built at.</param>
// See ADR-1652 decisions 3 and 4.
internal class DefaultX509ChainKeyResolver(ISecretKeyFactory keyFactory, TimeProvider timeProvider)
    : IX509ChainKeyResolver
{
    /// <summary>
    /// The most certificates an <c>x5c</c> header parameter may carry.
    /// </summary>
    private const int MaxChainLength = 10;

    /// <summary>
    /// The object identifier of the Subject Alternative Name extension.
    /// </summary>
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    /// <summary>
    /// The context-specific tag number of a URI general name.
    /// </summary>
    private const int UriTagNumber = 6;

    /// <summary>
    /// Gets the factory that builds the key of the end-entity certificate.
    /// </summary>
    private ISecretKeyFactory KeyFactory { get; } = keyFactory;

    /// <summary>
    /// Gets the clock that gives the time the chain is built at.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <inheritdoc />
    public ValueTask<IEnumerable<SecretKey>> ResolveAsync(
        JoseToken token,
        IReadOnlyList<X509Certificate2> trustAnchors,
        X509RevocationMode revocationMode,
        IPropertyBag propertyBag,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(trustAnchors);
        ArgumentNullException.ThrowIfNull(propertyBag);
        cancellationToken.ThrowIfCancellationRequested();

        var chain = ReadChain(token.Header);
        var count = chain.GetArrayLength();
        var certificates = new List<X509Certificate2>(count);
        try
        {
            foreach (var element in chain.EnumerateArray())
            {
                var certificate = LoadCertificate(element);
                certificates.Add(certificate);
            }

            var now = TimeProvider.GetUtcNow();
            BuildChain(certificates, trustAnchors, revocationMode, now, cancellationToken);

            var leaf = certificates[0];
            var uriNames = ReadUriNames(leaf);
            var key = CreateKey(leaf);
            var issuer = new X509ChainIssuer(leaf.Subject, uriNames);
            propertyBag.SetValue(X509ChainIssuer.PropertyKey, issuer);
            return ValueTask.FromResult<IEnumerable<SecretKey>>([key]);
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    /// <summary>
    /// Reads the <c>x5c</c> header parameter of a token.
    /// </summary>
    /// <param name="header">The token's header.</param>
    /// <returns>The <c>x5c</c> array, of one to ten elements, the end-entity certificate first.</returns>
    /// <exception cref="JwtValidationException">The header has no <c>x5c</c>, or it is not an array of one to ten
    /// elements.</exception>
    private static JsonElement ReadChain(JsonElement header)
    {
        if (
            header.ValueKind != JsonValueKind.Object
            || !header.TryGetProperty(JoseClaimNames.Header.X5c, out var chain)
        )
        {
            throw new JwtValidationException("The token's header carries no 'x5c' parameter.")
            {
                FailureCode = JwtValidationFailureCodes.KeyNotFound,
            };
        }

        if (chain.ValueKind != JsonValueKind.Array)
            throw CreateFailure("The 'x5c' header parameter is not an array.");

        var length = chain.GetArrayLength();
        if (length is < 1 or > MaxChainLength)
            throw CreateFailure(
                "The 'x5c' header parameter must carry between one and ten certificates."
            );

        return chain;
    }

    /// <summary>
    /// Loads one certificate of the <c>x5c</c> header parameter from its base64 DER.
    /// </summary>
    /// <param name="element">The element of the <c>x5c</c> array.</param>
    /// <returns>The certificate.</returns>
    /// <exception cref="JwtValidationException">The element is not a base64 string, or its bytes are not a DER
    /// certificate.</exception>
    private static X509Certificate2 LoadCertificate(JsonElement element)
    {
        var text = element.ValueKind == JsonValueKind.String ? element.GetString() : null;
        if (
            string.IsNullOrEmpty(text) || !BinaryTextEncoding.IsValid(text, BinaryTextFormat.Base64)
        )
            throw CreateFailure(
                "A certificate of the 'x5c' header parameter is not a base64 string."
            );

        // A certificate holds no secret, so its buffer isn't sensitive.
        using var lease = BinaryTextEncoding.RentDecoded(
            text,
            BinaryTextFormat.Base64,
            isSensitive: false,
            out Span<byte> der
        );
        try
        {
            return X509CertificateLoader.LoadCertificate(der);
        }
        catch (CryptographicException exception)
        {
            throw CreateFailure(
                "A certificate of the 'x5c' header parameter is not a DER certificate.",
                exception
            );
        }
    }

    /// <summary>
    /// Creates the key of the end-entity certificate.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <returns>The key.</returns>
    /// <exception cref="JwtValidationException">The key cannot be read.</exception>
    private AsymmetricSecretKey CreateKey(X509Certificate2 leaf)
    {
        var metadata = new KeyMetadata();
        try
        {
            var key = KeyFactory.Create(metadata, leaf);
            return key as AsymmetricSecretKey
                ?? throw CreateFailure("The key of the end-entity certificate is not asymmetric.");
        }
        catch (Exception exception)
            when (exception is ArgumentException or CryptographicException or NotSupportedException)
        {
            throw CreateFailure("The key of the end-entity certificate cannot be read.", exception);
        }
    }

    /// <summary>
    /// Builds the chain of the end-entity certificate with each policy <see cref="CreateChainPolicies"/> gives, in
    /// order.
    /// </summary>
    /// <param name="certificates">The certificates of the <c>x5c</c> header parameter, the end-entity certificate
    /// first.</param>
    /// <param name="trustAnchors">The caller's trust anchors.</param>
    /// <param name="revocationMode">The caller's revocation mode.</param>
    /// <param name="now">The time to build the chain at.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <exception cref="JwtValidationException">The chain does not build to a trust anchor.</exception>
    /// <exception cref="OperationCanceledException">The token is canceled before a build starts.</exception>
    private static void BuildChain(
        List<X509Certificate2> certificates,
        IReadOnlyList<X509Certificate2> trustAnchors,
        X509RevocationMode revocationMode,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        var leaf = certificates[0];
        var policies = CreateChainPolicies(certificates, trustAnchors, revocationMode, now);
        foreach (var policy in policies)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryBuildChain(leaf, policy))
                throw CreateFailure("The certificate chain does not build to a trust anchor.");
        }
    }

    /// <summary>
    /// Creates the policies that build the chain of the end-entity certificate, in the order they build it: offline
    /// with no revocation check, then, when the caller asks for one, with the caller's revocation mode.
    /// </summary>
    /// <param name="certificates">The certificates of the <c>x5c</c> header parameter, the end-entity certificate
    /// first.</param>
    /// <param name="trustAnchors">The caller's trust anchors.</param>
    /// <param name="revocationMode">The caller's revocation mode.</param>
    /// <param name="now">The time to build the chain at.</param>
    /// <returns>The policies.</returns>
    internal static IReadOnlyList<X509ChainPolicy> CreateChainPolicies(
        List<X509Certificate2> certificates,
        IReadOnlyList<X509Certificate2> trustAnchors,
        X509RevocationMode revocationMode,
        DateTimeOffset now
    )
    {
        // The first build checks no revocation, so no certificate in the header makes the build fetch an address
        // before its chain has built to the caller's anchors. See ADR-1652 decision 3.
        var offline = CreatePolicy(certificates, trustAnchors, X509RevocationMode.NoCheck, now);
        if (revocationMode == X509RevocationMode.NoCheck)
            return [offline];

        var revocation = CreatePolicy(certificates, trustAnchors, revocationMode, now);
        return [offline, revocation];
    }

    /// <summary>
    /// Creates the chain policy for one build: custom root trust over the caller's anchors alone, the other
    /// certificates of the header as the extra store, and no download.
    /// </summary>
    /// <param name="certificates">The certificates of the <c>x5c</c> header parameter, the end-entity certificate
    /// first.</param>
    /// <param name="trustAnchors">The caller's trust anchors.</param>
    /// <param name="revocationMode">The revocation mode of this build.</param>
    /// <param name="now">The time to build the chain at.</param>
    /// <returns>The policy.</returns>
    private static X509ChainPolicy CreatePolicy(
        List<X509Certificate2> certificates,
        IReadOnlyList<X509Certificate2> trustAnchors,
        X509RevocationMode revocationMode,
        DateTimeOffset now
    )
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = revocationMode,
            VerificationTime = now.UtcDateTime,
            VerificationTimeIgnored = false,
            DisableCertificateDownloads = true,
        };
        foreach (var anchor in trustAnchors)
            policy.CustomTrustStore.Add(anchor);

        for (var index = 1; index < certificates.Count; index++)
            policy.ExtraStore.Add(certificates[index]);

        return policy;
    }

    /// <summary>
    /// Builds the chain of the end-entity certificate with one policy.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <param name="policy">The policy to build with.</param>
    /// <returns><c>true</c> when the chain builds to a trust anchor; otherwise, <c>false</c>.</returns>
    private static bool TryBuildChain(X509Certificate2 leaf, X509ChainPolicy policy)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy = policy;
        try
        {
            return chain.Build(leaf);
        }
        catch (CryptographicException)
        {
            // Reported as an untrusted chain.
            return false;
        }
        finally
        {
            // The chain's elements are new instances, never the caller's certificates.
            foreach (var element in chain.ChainElements)
                element.Certificate.Dispose();
        }
    }

    /// <summary>
    /// Reads the URI Subject Alternative Names of a certificate.
    /// </summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The URI names in order; none when the certificate has no such extension.</returns>
    /// <exception cref="JwtValidationException">The extension is not well-formed DER.</exception>
    private static ImmutableArray<string> ReadUriNames(X509Certificate2 certificate)
    {
        var builder = ImmutableArray.CreateBuilder<string>();
        try
        {
            var uriTag = new Asn1Tag(TagClass.ContextSpecific, UriTagNumber);
            foreach (var extension in certificate.Extensions)
            {
                if (
                    !string.Equals(
                        extension.Oid?.Value,
                        SubjectAlternativeNameOid,
                        StringComparison.Ordinal
                    )
                )
                    continue;

                var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
                var names = reader.ReadSequence();
                reader.ThrowIfNotEmpty();
                while (names.HasData)
                {
                    var tag = names.PeekTag();
                    if (tag == uriTag)
                    {
                        var uri = names.ReadCharacterString(UniversalTagNumber.IA5String, tag);
                        builder.Add(uri);
                    }
                    else
                    {
                        names.ReadEncodedValue();
                    }
                }
            }
        }
        catch (AsnContentException exception)
        {
            throw CreateFailure(
                "The Subject Alternative Name extension of the end-entity certificate is not well-formed.",
                exception
            );
        }

        return builder.ToImmutable();
    }

    /// <summary>
    /// Creates the failure of a certificate or chain that cannot be used.
    /// </summary>
    /// <param name="message">The error message.</param>
    /// <returns>The exception, whose failure code is <see cref="JwtValidationFailureCodes.InvalidCertificate"/>.</returns>
    private static JwtValidationException CreateFailure(string message) =>
        new(message) { FailureCode = JwtValidationFailureCodes.InvalidCertificate };

    /// <summary>
    /// Creates the failure of a certificate or chain that cannot be used, with its cause.
    /// </summary>
    /// <param name="message">The error message.</param>
    /// <param name="inner">The cause.</param>
    /// <returns>The exception, whose failure code is <see cref="JwtValidationFailureCodes.InvalidCertificate"/>.</returns>
    private static JwtValidationException CreateFailure(string message, Exception inner) =>
        new(message, inner) { FailureCode = JwtValidationFailureCodes.InvalidCertificate };
}
