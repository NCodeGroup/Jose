// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.Keys;
using NCode.Jwk;

namespace NCode.Jose.Tests.JsonWebKeys;

// See ADR-1592.
public class SymmetricJsonWebKeyProjectionTests : BaseTests
{
    private SymmetricJsonWebKeyProjection Projection { get; } = new();

    #region KeyType Property Tests

    [Fact]
    public void KeyType_WhenRead_IsSymmetric()
    {
        Assert.Equal(SecretKeyTypes.Symmetric, Projection.KeyType);
    }

    #endregion

    #region JwkKeyType Property Tests

    [Fact]
    public void JwkKeyType_WhenRead_IsOct()
    {
        Assert.Same(JsonWebKeyTypeDescriptors.Oct, Projection.JwkKeyType);
    }

    #endregion

    #region ExportPublicKey Tests

    [Fact]
    public void ExportPublicKey_WhenKeyIsSymmetric_ReturnsNull()
    {
        var secretKey = SecretKeyFactory.CreateSymmetric(new KeyMetadata(), new byte[32]);

        var exported = Projection.ExportPublicKey(secretKey);

        Assert.Null(exported);
    }

    #endregion

    #region ReadPublicKey Tests

    [Fact]
    public void ReadPublicKey_WhenAnyElement_ThrowsNotSupportedException()
    {
        var element = JsonElement.Parse("""{"kty":"oct"}""");

        Assert.Throws<NotSupportedException>(() => Projection.ReadPublicKey(element));
    }

    #endregion
}
