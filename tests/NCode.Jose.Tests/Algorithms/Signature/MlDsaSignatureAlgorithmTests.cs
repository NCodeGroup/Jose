// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Jose.Algorithms.Signature;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.Algorithms.Signature;

/// <summary>
/// Tests of <see cref="MlDsaSignatureAlgorithm"/>. The tests that need ML-DSA are reported as skipped where the running
/// OS does not provide it (<see cref="MLDsa.IsSupported"/>).
/// </summary>
public class MlDsaSignatureAlgorithmTests : BaseTests
{
    #region Verify Tests

    [MlDsaFact]
    public void Verify_WhenGivenKey_VerifiesThroughKey()
    {
        using var source = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var secretKey = new RecordingAkpSecretKey(source);
        var algorithm = new MlDsaSignatureAlgorithm(
            "ML-DSA-65",
            MLDsaAlgorithm.MLDsa65,
            HashAlgorithmName.SHA384
        );
        var data = new byte[16];
        var signature = source.SignData(data);

        var result = algorithm.Verify(secretKey, data, signature);

        Assert.True(result);
        Assert.Equal(1, secretKey.VerifyDataCalls);
    }

    #endregion

    /// <summary>
    /// An ML-DSA key that holds only its public half, verifies through the <see cref="MLDsa"/> it wraps, counts each
    /// verification and refuses an export, so a verification that exports the key fails.
    /// </summary>
    /// <param name="mlDsa">The key that verifies each signature.</param>
    private sealed class RecordingAkpSecretKey(MLDsa mlDsa)
        : AkpSecretKey(
            new KeyMetadata { KeyId = "keyId" },
            mlDsa.Algorithm,
            mlDsa.ExportMLDsaPublicKey(),
            certificateRawData: null
        )
    {
        /// <summary>
        /// Gets or sets how many times the key verified a signature.
        /// </summary>
        public int VerifyDataCalls { get; set; }

        /// <inheritdoc />
        public override bool HasPrivateKey => false;

        /// <inheritdoc />
        public override MLDsa ExportMLDsa() =>
            throw new InvalidOperationException("The key was exported.");

        /// <inheritdoc />
        public override bool VerifyData(
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature,
            ReadOnlySpan<byte> context = default
        )
        {
            VerifyDataCalls++;
            return mlDsa.VerifyData(data, signature, context);
        }
    }
}
