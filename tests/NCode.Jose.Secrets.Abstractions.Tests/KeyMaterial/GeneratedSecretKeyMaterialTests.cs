// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Reflection;
using NCode.Buffers;

namespace NCode.Jose.Secrets.KeyMaterial;

// See ADR-1572.
public class GeneratedSecretKeyMaterialTests
{
    private const string SecretText = "c2VjcmV0";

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
        var secretMaterial = Secret.Create<char>(SecretText);
        var destination = new char[secretMaterial.Length];
        var material = Create(secretMaterial);

        material.Dispose();

        Assert.Throws<ObjectDisposedException>(() => secretMaterial.CopyTo(destination));
    }

    [Fact]
    public void Dispose_WhenCalledTwice_DoesNotThrow()
    {
        var secretMaterial = Secret.Create<char>(SecretText);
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
    public void ToString_Always_PrintsOnlyTheTypeName()
    {
        var secretMaterial = Secret.Create<char>(SecretText);
        using var material = Create(secretMaterial);

        var text = material.ToString();

        Assert.Equal(typeof(GeneratedSecretKeyMaterial).ToString(), text);
    }

    #endregion

    #region SecretMaterial Property Tests

    [Fact]
    public void SecretMaterial_Always_PrintsRedacted()
    {
        var secretMaterial = Secret.Create<char>(SecretText);
        using var material = Create(secretMaterial);

        var text = material.SecretMaterial?.ToString();
        var display = typeof(Secret<char>).GetCustomAttribute<DebuggerDisplayAttribute>();

        Assert.Equal("[REDACTED]", text);
        Assert.Equal("[REDACTED]", display?.Value);
    }

    #endregion
}
