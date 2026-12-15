// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Reference;

public class AlgorithmCellsTests
{
    #region PackageOf Tests

    [Fact]
    public async Task PackageOf_WhenALaterPackageRegistersTheAlgorithm_NamesThatPackage()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );
        var edDsa = eachPackage[^1].Find(AlgorithmType.DigitalSignature, "EdDSA");
        Assert.NotNull(edDsa);

        var package = AlgorithmCells.PackageOf(eachPackage, edDsa);

        Assert.Equal("NCode.Jose.EdDsa", package);
    }

    #endregion

    #region KeyOf Tests

    [Fact]
    public async Task KeyOf_WhenALaterPackageAddsAKeyType_NamesThatPackage()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );
        var ecdhEs = eachPackage[^1].Find(AlgorithmType.KeyManagement, "ECDH-ES");
        Assert.NotNull(ecdhEs);

        var key = AlgorithmCells.KeyOf(eachPackage, ecdhEs);

        Assert.Equal(
            "`EC` on `P-256`,<br />`P-384` or `P-521`<br />`OKP` on `X25519` or `X448`,"
                + "<br />with NCode.Jose.EdDsa",
            key
        );
    }

    [Fact]
    public async Task KeyOf_WhenGivenAContentEncryptionAlgorithm_NamesItsContentKey()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );
        var a256Gcm = eachPackage[^1]
            .Find(AlgorithmType.AuthenticatedEncryption, "A256GCM");
        Assert.NotNull(a256Gcm);

        var key = AlgorithmCells.KeyOf(eachPackage, a256Gcm);

        Assert.Equal("256-bit content key", key);
    }

    #endregion

    #region FormatKeyType Tests

    [Theory]
    [InlineData(128, 128, 0, "`oct`, 128 bits")]
    [InlineData(256, int.MaxValue, 8, "`oct`, 256 bits or more")]
    [InlineData(2048, 16384, 64, "`oct`, 2048 to 16384 bits")]
    public void FormatKeyType_WhenGivenSizes_NamesThem(
        int minSize,
        int maxSize,
        int skipSize,
        string expected
    )
    {
        var keyType = new AlgorithmKeyType(
            typeof(SymmetricSecretKey),
            [new KeySizes(minSize, maxSize, skipSize)]
        );

        var text = AlgorithmCells.FormatKeyType(keyType);

        Assert.Equal(expected, text);
    }

    [Fact]
    public void FormatKeyType_WhenGivenCurves_NamesThemInASentence()
    {
        var keyType = AlgorithmKeyType.OnCurves(
            typeof(EccSecretKey),
            [new("P-256", 256), new("P-384", 384), new("P-521", 521)]
        );

        var text = AlgorithmCells.FormatKeyType(keyType);

        Assert.Equal("`EC` on `P-256`,<br />`P-384` or `P-521`", text);
    }

    [Fact]
    public void FormatKeyType_WhenGivenAnAkpKeyType_NamesOnlyItsKty()
    {
        var keyType = new AlgorithmKeyType(
            typeof(AkpSecretKey),
            [new KeySizes(10496, 10496, 0)]
        );

        var text = AlgorithmCells.FormatKeyType(keyType);

        Assert.Equal("`AKP`", text);
    }

    #endregion
}
