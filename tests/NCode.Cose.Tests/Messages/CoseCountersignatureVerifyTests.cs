// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

public class CoseCountersignatureVerifyTests
{
    private const string Es512KeyId = "bilbo.baggins@hobbiton.example";

    private static byte[] Hex(string hex) => CoseTestKeys.Hex(hex);

    private static CoseCountersignatureParameters Parameters(
        int algorithm,
        params SecretKey[] keys
    ) => new() { ValidAlgorithms = [algorithm], Keys = keys };

    private static SecretKey EcPublic(CoseTestHost host) =>
        CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            keyId: "11"
        );

    private static SecretKey Ed25519(CoseTestHost host) =>
        CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");

    private static void AssertVerifiedOnTheBody(
        IReadOnlyList<CoseCountersignatureResult> results,
        int algorithm
    )
    {
        var result = Assert.Single(results);
        Assert.True(result.IsVerified);
        Assert.Equal(CoseCountersignatureTarget.Message, result.Target);
        Assert.Equal(0, result.Index);
        Assert.NotNull(result.Algorithm);
        Assert.Equal(algorithm, result.Algorithm.Identifier);
    }

    #region VerifyCountersignatures Tests

    [Fact]
    public async Task VerifyCountersignatures_RfcSign_VerifiesTheBodyCountersignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es256, EcPublic(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedSign),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.Es256);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcSign1_VerifiesTheEs512Countersignature()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP521Public(host.KeyFactory, Es512KeyId);
        var parameters = Parameters(CoseAlgorithmIdentifiers.Es512, key);

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedSign1),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.Es512);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcEncrypt0_VerifiesWithoutTheContentKey()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedEncrypt0),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcMac_VerifiesTheBodyCountersignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_RfcMac0_VerifiesTheBodyCountersignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedMac0),
            parameters
        );

        AssertVerifiedOnTheBody(results, CoseAlgorithmIdentifiers.EdDsa);
    }

    [Fact]
    public async Task VerifyCountersignatures_SignatureCountersignature_TargetsTheSignature()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(
            Hex(CoseVectors.CountersignedSignature),
            parameters
        );

        var result = Assert.Single(results);
        Assert.True(result.IsVerified);
        Assert.Equal(CoseCountersignatureTarget.Signature(0), result.Target);
        Assert.Equal(0, result.Index);
        Assert.NotNull(result.Algorithm);
        Assert.Equal(CoseAlgorithmIdentifiers.EdDsa, result.Algorithm.Identifier);
    }

    [Fact]
    public async Task VerifyCountersignatures_NoCountersignature_ReturnsNoResult()
    {
        await using var host = new CoseTestHost();
        var parameters = Parameters(CoseAlgorithmIdentifiers.EdDsa, Ed25519(host));

        var results = host.Serializer.VerifyCountersignatures(Hex(CoseVectors.V7Mac0), parameters);

        Assert.Empty(results);
    }

    #endregion
}
