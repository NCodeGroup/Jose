// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;

namespace NCode.Cose.Tests;

public sealed class CoseCertificateChainPolicyTests : IDisposable
{
    private CoseTestCertificates Certificates { get; } = new();

    public void Dispose() => Certificates.Dispose();

    #region ThrowIfUnsafe Tests

    [Fact]
    public void ThrowIfUnsafe_WhenThereIsNoPolicy_DoesNotThrow()
    {
        var exception = Record.Exception(() =>
            CoseCertificateChainPolicy.ThrowIfUnsafe(null, "parameters")
        );

        Assert.Null(exception);
    }

    [Fact]
    public void ThrowIfUnsafe_WhenThePolicyTrustsTheSystemStore_ThrowsArgumentException()
    {
        var policy = Certificates.CreatePolicy();
        policy.TrustMode = X509ChainTrustMode.System;

        var exception = Assert.Throws<ArgumentException>(() =>
            CoseCertificateChainPolicy.ThrowIfUnsafe(policy, "parameters")
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ThrowIfUnsafe_WhenTheStoreHoldsNoAnchor_ThrowsArgumentException()
    {
        var policy = Certificates.CreatePolicy();
        policy.CustomTrustStore.Clear();

        var exception = Assert.Throws<ArgumentException>(() =>
            CoseCertificateChainPolicy.ThrowIfUnsafe(policy, "parameters")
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
        var policy = Certificates.CreatePolicy();
        policy.VerificationFlags |= flag;

        var exception = Assert.Throws<ArgumentException>(() =>
            CoseCertificateChainPolicy.ThrowIfUnsafe(policy, "parameters")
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
        var policy = Certificates.CreatePolicy();
        policy.VerificationFlags |= flag;

        var exception = Record.Exception(() =>
            CoseCertificateChainPolicy.ThrowIfUnsafe(policy, "parameters")
        );

        Assert.Null(exception);
    }

    #endregion
}
