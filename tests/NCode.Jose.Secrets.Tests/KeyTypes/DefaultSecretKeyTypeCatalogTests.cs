// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Secrets.KeyMaterial;

namespace NCode.Jose.Secrets.KeyTypes;

public class DefaultSecretKeyTypeCatalogTests : BaseTests
{
    private static ISecretKeyFactory Factory { get; } = Mock.Of<ISecretKeyFactory>();

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenDescriptorsHaveDistinctKeyTypes_IndexesEveryKeyType()
    {
        var rsa = new RsaSecretKeyTypeDescriptor(Factory);
        var symmetric = new SymmetricSecretKeyTypeDescriptor(Factory);

        var catalog = new DefaultSecretKeyTypeCatalog([rsa, symmetric]);

        Assert.Equal(2, catalog.Descriptors.Count);
        var found = catalog.TryGet(SecretKeyTypes.Symmetric, out var descriptor);
        Assert.True(found);
        Assert.Same(symmetric, descriptor);
    }

    #endregion

    #region TryGet Tests

    [Fact]
    public void TryGet_WhenKeyTypeIsOverridden_ReturnsLastRegistered()
    {
        var original = new RsaSecretKeyTypeDescriptor(Factory);
        var replacement = new RsaSecretKeyTypeDescriptor(Factory);
        var catalog = new DefaultSecretKeyTypeCatalog([original, replacement]);

        var found = catalog.TryGet(SecretKeyTypes.Rsa, out var descriptor);

        Assert.True(found);
        Assert.Same(replacement, descriptor);
    }

    [Fact]
    public void TryGet_WhenUnknown_ReturnsFalse()
    {
        var catalog = new DefaultSecretKeyTypeCatalog([new RsaSecretKeyTypeDescriptor(Factory)]);

        var found = catalog.TryGet("okp", out var descriptor);

        Assert.False(found);
        Assert.Null(descriptor);
    }

    #endregion
}
