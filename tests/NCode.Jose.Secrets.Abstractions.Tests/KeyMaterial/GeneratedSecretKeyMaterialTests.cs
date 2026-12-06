// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;

namespace NCode.Jose.Secrets.KeyMaterial;

// See ADR-1571.
public class GeneratedSecretKeyMaterialTests
{
    private static GeneratedSecretKeyMaterial Create(Secret<char>? secretMaterial) =>
        new()
        {
            KeySizeBits = 256,
            SecretEncoding = SecretEncodings.SymmetricRaw,
            SecretMaterial = secretMaterial,
            PublicKey = null,
        };

    #region Dispose Tests

    [Fact]
    public void Dispose_WhenItHoldsSecretMaterial_DisposesIt()
    {
        var secretMaterial = Secret.Create<char>("c2VjcmV0");
        var destination = new char[secretMaterial.Length];
        var material = Create(secretMaterial);

        material.Dispose();

        Assert.Throws<ObjectDisposedException>(() => secretMaterial.CopyTo(destination));
    }

    [Fact]
    public void Dispose_WhenCalledTwice_DoesNotThrow()
    {
        var secretMaterial = Secret.Create<char>("c2VjcmV0");
        var material = Create(secretMaterial);
        material.Dispose();

        var exception = Record.Exception(material.Dispose);

        Assert.Null(exception);
    }

    [Fact]
    public void Dispose_WhenItHoldsNoSecretMaterial_DoesNotThrow()
    {
        var material = Create(secretMaterial: null);

        var exception = Record.Exception(material.Dispose);

        Assert.Null(exception);
    }

    #endregion

    #region ToString Tests

    [Fact]
    public void ToString_Always_CarriesNoSecretMaterial()
    {
        var secretMaterial = Secret.Create<char>("c2VjcmV0");
        using var material = Create(secretMaterial);

        var text = material.ToString();

        Assert.DoesNotContain("c2VjcmV0", text, StringComparison.Ordinal);
    }

    #endregion
}
