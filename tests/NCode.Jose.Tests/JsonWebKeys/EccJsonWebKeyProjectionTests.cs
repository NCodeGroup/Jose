// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.KeyTypes;

namespace NCode.Jose.Tests.JsonWebKeys;

// See ADR-1068 and ADR-1592.
public class EccJsonWebKeyProjectionTests : BaseTests
{
    private EccSecretKeyTypeDescriptor Descriptor { get; }

    private EccJsonWebKeyProjection Projection { get; } = new(new DefaultEccCurveCatalog([]));

    public EccJsonWebKeyProjectionTests()
    {
        Descriptor = new EccSecretKeyTypeDescriptor(
            CreateStrictMock<ISecretKeyFactory>().Object,
            new DefaultEccCurveCatalog([])
        );
    }

    private ImportedSecretKeyMaterial Import(string x, string y)
    {
        var jwk = JsonElement.Parse($$"""{"kty":"EC","crv":"P-256","x":"{{x}}","y":"{{y}}"}""");
        var parameters = Projection.ReadPublicKey(jwk);
        var keyMaterial = BufferFactory.CreateArrayBufferWriter();
        return Descriptor.ImportPublicKeyMaterial(parameters, ref keyMaterial);
    }

    private static (byte[] X, byte[] Y) CreateP256Point()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
        return (parameters.Q.X!, parameters.Q.Y!);
    }

    #region ReadPublicKey Tests

    [Fact]
    public void ReadPublicKey_WhenPointIsOnTheCurve_ImportsTheKey()
    {
        var (x, y) = CreateP256Point();

        var material = Import(
            BinaryTextEncoding.EncodeToString(x, BinaryTextFormat.Base64UrlStrict),
            BinaryTextEncoding.EncodeToString(y, BinaryTextFormat.Base64UrlStrict)
        );

        Assert.Equal(SecretEncodings.Spki, material.SecretEncoding);
        Assert.Equal(256, material.KeySizeBits);
    }

    [Fact]
    public void ReadPublicKey_WhenPointIsNotOnTheCurve_Throws()
    {
        var (x, _) = CreateP256Point();
        var encodedX = BinaryTextEncoding.EncodeToString(x, BinaryTextFormat.Base64UrlStrict);

        var exception = Assert.Throws<ArgumentException>(() => Import(encodedX, encodedX));

        Assert.Contains("'P-256'", exception.Message);
        Assert.Contains("not on the curve", exception.Message);
    }

    [Fact]
    public void ReadPublicKey_WhenACoordinateIsShorterThanTheField_Throws()
    {
        var (x, y) = CreateP256Point();
        var shortX = BinaryTextEncoding.EncodeToString(
            x.AsSpan(1),
            BinaryTextFormat.Base64UrlStrict
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(shortX, BinaryTextEncoding.EncodeToString(y, BinaryTextFormat.Base64UrlStrict))
        );

        Assert.Contains("must each be 32 bytes", exception.Message);
        Assert.Contains("'P-256'", exception.Message);
    }

    [Fact]
    public void ReadPublicKey_WhenACoordinateIsLongerThanTheField_Throws()
    {
        var (x, y) = CreateP256Point();
        var longY = BinaryTextEncoding.EncodeToString([0, .. y], BinaryTextFormat.Base64UrlStrict);

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(BinaryTextEncoding.EncodeToString(x, BinaryTextFormat.Base64UrlStrict), longY)
        );

        Assert.Contains("must each be 32 bytes", exception.Message);
    }

    #endregion
}
