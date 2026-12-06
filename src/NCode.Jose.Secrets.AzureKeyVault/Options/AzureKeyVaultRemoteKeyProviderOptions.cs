// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.AzureKeyVault.Options;

/// <summary>
/// Contains the options for the Azure Key Vault remote key provider, bound from the <see cref="DefaultSectionName"/>
/// configuration section.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
[PublicAPI]
public sealed class AzureKeyVaultRemoteKeyProviderOptions
{
    /// <summary>
    /// Gets the name of the configuration section the options are bound from.
    /// </summary>
    public const string DefaultSectionName = "SecretProtection:RemoteKeyProviders:AzureKeyVault";

    /// <summary>
    /// Gets or sets the URI of the Key Vault or Managed HSM in which the provider creates and lists keys, such as
    /// <c>https://contoso.vault.azure.net</c>. When it is not set, the provider creates and lists no keys and still
    /// reads, signs with, decrypts with and disables keys in the vault each key identifier names.
    /// </summary>
    public string? VaultUri { get; set; }

    /// <summary>
    /// Gets or sets the prefix of the names of the tags that the provider writes on each key it creates and reads to
    /// list and retag its keys, such as <c>my-app</c> for the tag <c>my-app-deployment</c>: 1 to 32 lowercase letters
    /// and digits in groups separated by single hyphens, beginning with a letter. It names the application that owns
    /// the keys, so no other application's keys in the vault are listed. It is required when <see cref="VaultUri"/>
    /// is set.
    /// </summary>
    public string? TagPrefix { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the keys that the provider creates are protected by a hardware security
    /// module. The default is <see langword="true"/>.
    /// </summary>
    public bool HardwareProtected { get; set; } = true;
}
