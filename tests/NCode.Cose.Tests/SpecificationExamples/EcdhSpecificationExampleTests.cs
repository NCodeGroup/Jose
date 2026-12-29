// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves the direct ECDH-ES + HKDF recipients against published <c>COSE_Encrypt</c> examples: each decrypts as
/// published. ECDH-ES draws an ephemeral key no test can fix, so the examples only decrypt (ADR-1735).
/// </summary>
public sealed class EcdhSpecificationExampleTests
{
    // The P-256 key meriadoc.brandybuck@buckland.example of the cose-wg KeySet.txt.
    private const string MeriadocX =
        "65EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108DE439C08551D";
    private const string MeriadocY =
        "1E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9EECD0084D19C";
    private const string MeriadocD =
        "AFF907C99F9AD3AAE6C4CDF21122BCE2BD68B5283E6907154AD911840FA208CF";

    #region Decrypt Tests

    [Theory]
    [InlineData(CoseVectors.Rfc9052C31Encrypt, CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseVectors.CountersignedEncrypt, CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseVectors.CoseWgP256Hkdf51202, CoseAlgorithmIdentifiers.A256Gcm)]
    public async Task Decrypt_PublishedExample_ReturnsThePlaintext(string message, int algorithm)
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            MeriadocX,
            MeriadocY,
            MeriadocD,
            "meriadoc.brandybuck@buckland.example"
        );

        var decrypted = host.Serializer.Decrypt(
            CoseTestKeys.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [algorithm],
                ValidKeyDistributionAlgorithms =
                [
                    CoseAlgorithmIdentifiers.EcdhEsHkdf256,
                    CoseAlgorithmIdentifiers.EcdhEsHkdf512,
                ],
                Keys = [key],
            }
        );

        Assert.Equal(SpecificationExampleContent.Create(), decrypted.Content.ToArray());
        Assert.Equal(algorithm, decrypted.Algorithm.Identifier);
    }

    #endregion
}
