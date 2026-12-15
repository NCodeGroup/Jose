// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Jose.Certificates;

namespace NCode.Jose.Tests.Certificates;

// See ADR-1668.
public sealed class X509AnchoredChainTests : IDisposable
{
    private static DateTimeOffset StartTime { get; } = new(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

    private X509Certificate2 Root { get; }

    private X509Certificate2 Intermediate { get; }

    private X509Certificate2 Leaf { get; }

    private X509Certificate2 OtherRoot { get; }

    public X509AnchoredChainTests()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = CreateAuthority("CN=Test Root", rootKey, issuer: null);
        using var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var intermediate = CreateAuthority("CN=Test Intermediate", intermediateKey, root);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=Test Leaf", leafKey, HashAlgorithmName.SHA256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = CreateAuthority("CN=Test Other Root", otherKey, issuer: null);

        Root = X509CertificateLoader.LoadCertificate(root.RawData);
        Intermediate = X509CertificateLoader.LoadCertificate(intermediate.RawData);
        Leaf = leafRequest.Create(
            intermediate,
            StartTime.AddDays(-1),
            StartTime.AddDays(1),
            RandomNumberGenerator.GetBytes(8)
        );
        OtherRoot = X509CertificateLoader.LoadCertificate(other.RawData);
    }

    public void Dispose()
    {
        Root.Dispose();
        Intermediate.Dispose();
        Leaf.Dispose();
        OtherRoot.Dispose();
    }

    private static X509Certificate2 CreateAuthority(
        string subject,
        ECDsa key,
        X509Certificate2? issuer
    )
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true
            )
        );
        if (issuer is null)
            return request.CreateSelfSigned(StartTime.AddDays(-30), StartTime.AddDays(30));

        using var issued = request.Create(
            issuer,
            StartTime.AddDays(-20),
            StartTime.AddDays(20),
            RandomNumberGenerator.GetBytes(8)
        );
        return issued.CopyWithPrivateKey(key);
    }

    private static X509ChainPolicy CreatePolicy(X509Certificate2 anchor)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(anchor);
        return policy;
    }

    #region ThrowIfUnsafe Tests

    [Fact]
    public void ThrowIfUnsafe_WhenThereIsNoPolicy_DoesNotThrow()
    {
        var exception = Record.Exception(() => X509AnchoredChain.ThrowIfUnsafe(null, "parameters"));

        Assert.Null(exception);
    }

    [Fact]
    public void ThrowIfUnsafe_WhenThePolicyTrustsTheSystemStore_ThrowsArgumentException()
    {
        var policy = CreatePolicy(Root);
        policy.TrustMode = X509ChainTrustMode.System;

        var exception = Assert.Throws<ArgumentException>(() =>
            X509AnchoredChain.ThrowIfUnsafe(policy, "parameters")
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ThrowIfUnsafe_WhenTheStoreHoldsNoAnchor_ThrowsArgumentException()
    {
        var policy = CreatePolicy(Root);
        policy.CustomTrustStore.Clear();

        var exception = Assert.Throws<ArgumentException>(() =>
            X509AnchoredChain.ThrowIfUnsafe(policy, "parameters")
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Theory]
    [InlineData(X509VerificationFlags.AllowUnknownCertificateAuthority)]
    [InlineData(X509VerificationFlags.IgnoreInvalidBasicConstraints)]
    [InlineData(X509VerificationFlags.IgnoreNotTimeValid)]
    [InlineData(X509VerificationFlags.IgnoreInvalidPolicy)]
    public void ThrowIfUnsafe_WhenAFlagWeakensTrust_ThrowsArgumentException(
        X509VerificationFlags flag
    )
    {
        var policy = CreatePolicy(Root);
        policy.VerificationFlags |= flag;

        var exception = Assert.Throws<ArgumentException>(() =>
            X509AnchoredChain.ThrowIfUnsafe(policy, "parameters")
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Theory]
    [InlineData(X509VerificationFlags.NoFlag)]
    [InlineData(X509VerificationFlags.IgnoreEndRevocationUnknown)]
    [InlineData(X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown)]
    [InlineData(X509VerificationFlags.IgnoreRootRevocationUnknown)]
    [InlineData(X509VerificationFlags.IgnoreCtlSignerRevocationUnknown)]
    [InlineData(X509VerificationFlags.IgnoreInvalidName)]
    [InlineData(X509VerificationFlags.IgnoreWrongUsage)]
    [InlineData(X509VerificationFlags.IgnoreCtlNotTimeValid)]
    public void ThrowIfUnsafe_WhenAFlagKeepsTheAnchorsAndValidity_DoesNotThrow(
        X509VerificationFlags flag
    )
    {
        var policy = CreatePolicy(Root);
        policy.VerificationFlags |= flag;

        var exception = Record.Exception(() =>
            X509AnchoredChain.ThrowIfUnsafe(policy, "parameters")
        );

        Assert.Null(exception);
    }

    #endregion

    #region TryBuild Tests

    [Fact]
    public void TryBuild_WhenTheChainReachesTheAnchor_ReturnsTrue()
    {
        var policy = CreatePolicy(Root);

        var built = X509AnchoredChain.TryBuild(
            [Leaf, Intermediate],
            policy,
            StartTime,
            CancellationToken.None
        );

        Assert.True(built);
    }

    [Fact]
    public void TryBuild_WhenTheAnchorIsAnotherRoot_ReturnsFalse()
    {
        var policy = CreatePolicy(OtherRoot);

        var built = X509AnchoredChain.TryBuild(
            [Leaf, Intermediate],
            policy,
            StartTime,
            CancellationToken.None
        );

        Assert.False(built);
    }

    [Fact]
    public void TryBuild_WhenThePolicyIsWeakenedAfterTheCheck_BuildsWithTheCheckedCopy()
    {
        var policy = CreatePolicy(OtherRoot);
        var certificates = new WeakeningCertificateList([Leaf, Intermediate, Root], () =>
            policy.VerificationFlags |= X509VerificationFlags.AllowUnknownCertificateAuthority
        );

        var built = X509AnchoredChain.TryBuild(
            certificates,
            policy,
            StartTime,
            CancellationToken.None
        );

        Assert.True(
            certificates.Weakened,
            "No certificate was read by index, so nothing weakened the policy."
        );
        Assert.False(built, "The chain built with a policy weakened after its check.");
    }

    [Fact]
    public void TryBuild_WhenTheIntermediateIsMissing_ReturnsFalse()
    {
        var policy = CreatePolicy(Root);

        var built = X509AnchoredChain.TryBuild([Leaf], policy, StartTime, CancellationToken.None);

        Assert.False(built);
    }

    [Fact]
    public void TryBuild_WhenTheTimeIsAfterTheLeafExpires_ReturnsFalse()
    {
        var policy = CreatePolicy(Root);
        policy.VerificationTime = StartTime.UtcDateTime;
        policy.VerificationTimeIgnored = false;

        var built = X509AnchoredChain.TryBuild(
            [Leaf, Intermediate],
            policy,
            StartTime.AddDays(2),
            CancellationToken.None
        );

        Assert.False(built);
    }

    [Fact]
    public void TryBuild_WhenThePolicyTrustsTheSystemStore_ThrowsArgumentException()
    {
        var policy = CreatePolicy(Root);
        policy.TrustMode = X509ChainTrustMode.System;

        var exception = Assert.Throws<ArgumentException>(() =>
            X509AnchoredChain.TryBuild(
                [Leaf, Intermediate],
                policy,
                StartTime,
                CancellationToken.None
            )
        );

        Assert.Equal("policy", exception.ParamName);
    }

    [Fact]
    public void TryBuild_WhenNoCertificateIsGiven_ThrowsArgumentException()
    {
        var policy = CreatePolicy(Root);

        var exception = Assert.Throws<ArgumentException>(() =>
            X509AnchoredChain.TryBuild([], policy, StartTime, CancellationToken.None)
        );

        Assert.Equal("certificates", exception.ParamName);
    }

    [Fact]
    public void TryBuild_WhenTheCertificatesAreNull_ThrowsArgumentNullException()
    {
        var policy = CreatePolicy(Root);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            X509AnchoredChain.TryBuild(null!, policy, StartTime, CancellationToken.None)
        );

        Assert.Equal("certificates", exception.ParamName);
    }

    [Fact]
    public void TryBuild_WhenThePolicyIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            X509AnchoredChain.TryBuild(
                [Leaf, Intermediate],
                null!,
                StartTime,
                CancellationToken.None
            )
        );

        Assert.Equal("policy", exception.ParamName);
    }

    [Fact]
    public void TryBuild_WhenACertificateIsNull_ThrowsArgumentException()
    {
        var policy = CreatePolicy(Root);

        var exception = Assert.Throws<ArgumentException>(() =>
            X509AnchoredChain.TryBuild([Leaf, null!], policy, StartTime, CancellationToken.None)
        );

        Assert.Equal("certificates", exception.ParamName);
        Assert.StartsWith("A certificate is null.", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TryBuild_WhenTheRevocationStatusIsUnknown_ReturnsFalse()
    {
        var policy = CreatePolicy(Root);
        var builtWithoutRevocation = X509AnchoredChain.TryBuild(
            [Leaf, Intermediate],
            policy,
            StartTime,
            CancellationToken.None
        );
        Assert.True(builtWithoutRevocation, "The chain does not build without a revocation check.");
        // The fixture's certificates name no CRL distribution point, so an offline check finds no CRL and reports
        // each certificate's revocation status as unknown, on Windows and Linux alike, without a network call.
        policy.RevocationMode = X509RevocationMode.Offline;

        var built = X509AnchoredChain.TryBuild(
            [Leaf, Intermediate],
            policy,
            StartTime,
            CancellationToken.None
        );

        Assert.False(built);
    }

    [Fact]
    public void TryBuild_WhenThePolicyIgnoresAnUnknownRevocationStatus_ReturnsTrue()
    {
        var policy = CreatePolicy(Root);
        policy.RevocationMode = X509RevocationMode.Offline;
        policy.VerificationFlags =
            X509VerificationFlags.IgnoreEndRevocationUnknown
            | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreRootRevocationUnknown;

        var built = X509AnchoredChain.TryBuild(
            [Leaf, Intermediate],
            policy,
            StartTime,
            CancellationToken.None
        );

        Assert.True(built);
    }

    [Fact]
    public void TryBuild_WhenTheTokenIsCanceled_ThrowsOperationCanceledException()
    {
        var policy = CreatePolicy(Root);
        using var source = new CancellationTokenSource();
        source.Cancel();

        Assert.Throws<OperationCanceledException>(() =>
            X509AnchoredChain.TryBuild([Leaf, Intermediate], policy, StartTime, source.Token)
        );
    }

    #endregion

    #region CreateChainPolicies Tests

    [Fact]
    public void CreateChainPolicies_WhenThePolicyChecksNoRevocation_BuildsOnceOfflineWithoutDownloads()
    {
        var policy = CreatePolicy(Root);

        var policies = X509AnchoredChain.CreateChainPolicies(
            [Leaf, Intermediate],
            policy,
            StartTime
        );

        var chainPolicy = Assert.Single(policies);
        Assert.True(
            chainPolicy.DisableCertificateDownloads,
            "The chain policy lets the platform download certificates."
        );
        Assert.Equal(X509RevocationMode.NoCheck, chainPolicy.RevocationMode);
        Assert.Equal(X509ChainTrustMode.CustomRootTrust, chainPolicy.TrustMode);
        Assert.Equal(StartTime.UtcDateTime, chainPolicy.VerificationTime);
        Assert.False(chainPolicy.VerificationTimeIgnored);
        Assert.Equal(Root.RawData, Assert.Single(chainPolicy.CustomTrustStore).RawData);
        Assert.Equal(Intermediate.RawData, Assert.Single(chainPolicy.ExtraStore).RawData);
        Assert.False(policy.DisableCertificateDownloads);
        Assert.Empty(policy.ExtraStore);
    }

    [Fact]
    public void CreateChainPolicies_WhenThePolicyChecksRevocation_BuildsOfflineBeforeItChecksRevocation()
    {
        var policy = CreatePolicy(Root);
        policy.RevocationMode = X509RevocationMode.Online;
        policy.RevocationFlag = X509RevocationFlag.EntireChain;
        policy.UrlRetrievalTimeout = TimeSpan.FromSeconds(3);

        var policies = X509AnchoredChain.CreateChainPolicies(
            [Leaf, Intermediate],
            policy,
            StartTime
        );

        Assert.Collection(
            policies,
            offline =>
            {
                Assert.Equal(X509RevocationMode.NoCheck, offline.RevocationMode);
                Assert.True(offline.DisableCertificateDownloads);
            },
            revocation =>
            {
                Assert.Equal(X509RevocationMode.Online, revocation.RevocationMode);
                Assert.Equal(X509RevocationFlag.EntireChain, revocation.RevocationFlag);
                Assert.Equal(TimeSpan.FromSeconds(3), revocation.UrlRetrievalTimeout);
                Assert.True(revocation.DisableCertificateDownloads);
            }
        );
        Assert.Equal(X509RevocationMode.Online, policy.RevocationMode);
    }

    #endregion

    /// <summary>
    /// A list of the sender's certificates that weakens the caller's policy the first time a certificate is read by
    /// index, which <see cref="X509AnchoredChain.TryBuild"/> first does after it checks the policy.
    /// </summary>
    /// <param name="certificates">The certificates the list holds.</param>
    /// <param name="weaken">The action that weakens the policy.</param>
    private sealed class WeakeningCertificateList(
        IReadOnlyList<X509Certificate2> certificates,
        Action weaken
    ) : IReadOnlyList<X509Certificate2>
    {
        /// <summary>
        /// Gets a value indicating whether the list has weakened the policy.
        /// </summary>
        public bool Weakened { get; private set; }

        /// <summary>
        /// Gets the number of certificates.
        /// </summary>
        public int Count => certificates.Count;

        /// <summary>
        /// Gets the certificate at an index, weakening the policy on the first read.
        /// </summary>
        /// <param name="index">The index of the certificate.</param>
        public X509Certificate2 this[int index]
        {
            get
            {
                if (!Weakened)
                {
                    Weakened = true;
                    weaken();
                }

                return certificates[index];
            }
        }

        /// <summary>
        /// Enumerates the certificates without weakening the policy.
        /// </summary>
        /// <returns>The enumerator of the certificates.</returns>
        public IEnumerator<X509Certificate2> GetEnumerator() => certificates.GetEnumerator();

        /// <inheritdoc />
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
