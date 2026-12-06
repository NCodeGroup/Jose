// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Secrets.AzureKeyVault.Options;
using Xunit;

namespace NCode.Jose.Secrets.AzureKeyVault.Tests.Options;

public class AzureKeyVaultRemoteKeyProviderOptionsValidatorTests
{
    private static AzureKeyVaultRemoteKeyProviderOptionsValidator CreateValidator() => new();

    #region Validate Tests

    [Theory]
    [InlineData("https://contoso.vault.azure.net")]
    [InlineData("https://contoso.vault.azure.net/")]
    [InlineData("https://contoso.managedhsm.azure.net")]
    [InlineData("https://contoso.vault.azure.cn")]
    public void Validate_VaultUri_Succeeds(string vaultUri)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions { VaultUri = vaultUri, TagPrefix = "my-app" }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_NoVaultUri_Succeeds(string? vaultUri)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions { VaultUri = vaultUri, TagPrefix = "my-app" }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData("contoso.vault.azure.net")]
    [InlineData("http://contoso.vault.azure.net")]
    [InlineData("https://contoso")]
    [InlineData("https://contoso.vault.azure.net/keys/ncode")]
    [InlineData("https://contoso.vault.azure.net\n")]
    [InlineData("https://contoso.vault.azure.net:8443")]
    [InlineData("https://user@contoso.vault.azure.net")]
    public void Validate_InvalidVaultUri_Fails(string vaultUri)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions { VaultUri = vaultUri, TagPrefix = "my-app" }
        );

        Assert.True(result.Failed);
        Assert.Contains("VaultUri", result.FailureMessage);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Validate_HardwareProtected_DoesNotAffectTheResult(bool hardwareProtected)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = "my-app",
                HardwareProtected = hardwareProtected,
            }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_VaultUriWithoutTagPrefix_Fails(string? tagPrefix)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = tagPrefix,
            }
        );

        Assert.True(result.Failed);
        Assert.Contains("TagPrefix", result.FailureMessage);
    }

    [Theory]
    [InlineData("my-app")]
    [InlineData("ncode-identity")]
    [InlineData("a1-b2")]
    [InlineData("abcdefghijklmnopqrstuvwxyz-abcde")]
    public void Validate_TagPrefix_Succeeds(string tagPrefix)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = tagPrefix,
            }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData("My-App")]
    [InlineData("1app")]
    [InlineData("my--app")]
    [InlineData("my-app-")]
    [InlineData("my:app")]
    [InlineData("my_app")]
    [InlineData("my-app\n")]
    [InlineData("abcdefghijklmnopqrstuvwxyz-abcdef")]
    public void Validate_InvalidTagPrefix_Fails(string tagPrefix)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = tagPrefix,
            }
        );

        Assert.True(result.Failed);
        Assert.Contains("TagPrefix", result.FailureMessage);
    }

    [Fact]
    public void Validate_NullOptions_Throws()
    {
        var validator = CreateValidator();

        Assert.Throws<ArgumentNullException>(() => validator.Validate(null, null!));
    }

    #endregion
}
