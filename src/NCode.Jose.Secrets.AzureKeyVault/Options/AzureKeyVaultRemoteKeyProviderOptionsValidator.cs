// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace NCode.Jose.Secrets.AzureKeyVault.Options;

/// <summary>
/// Validates the Azure Key Vault remote key provider options when the host starts, so a malformed vault URI, or a tag
/// prefix that is malformed or missing beside a vault URI, stops the host instead of failing the first time a key is
/// created. A provider without a vault URI registers, and creates and lists no keys.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md) and [NCodeGroup/identity ADR-1137](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1137-configuration-binds-strictly-and-every-option-timer-period-and-retention-is-validated-at-startup.md) (configuration is validated at startup).
internal sealed partial class AzureKeyVaultRemoteKeyProviderOptionsValidator
    : IValidateOptions<AzureKeyVaultRemoteKeyProviderOptions>
{
    private const int MaximumTagPrefixLength = 32;

    // '\z' rather than '$', which also matches before a trailing newline; the pattern accepts ASCII letters and digits
    // only.
    [GeneratedRegex(@"^https://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/?\z")]
    private static partial Regex VaultUriPattern();

    [GeneratedRegex(@"^[a-z][a-z0-9]*(-[a-z0-9]+)*\z")]
    private static partial Regex TagPrefixPattern();

    /// <inheritdoc />
    public ValidateOptionsResult Validate(
        string? name,
        AzureKeyVaultRemoteKeyProviderOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string>? failures = null;

        if (!string.IsNullOrEmpty(options.VaultUri) && !VaultUriPattern().IsMatch(options.VaultUri))
        {
            failures ??= [];
            failures.Add(
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri must be the HTTPS URI of a Key Vault or Managed HSM, such as https://contoso.vault.azure.net."
            );
        }

        if (
            !string.IsNullOrEmpty(options.TagPrefix)
            && (
                options.TagPrefix.Length > MaximumTagPrefixLength
                || !TagPrefixPattern().IsMatch(options.TagPrefix)
            )
        )
        {
            failures ??= [];
            failures.Add(
                $"SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix must be 1 to {MaximumTagPrefixLength} lowercase letters and digits in groups separated by single hyphens, beginning with a letter, such as my-app."
            );
        }

        if (!string.IsNullOrEmpty(options.VaultUri) && string.IsNullOrEmpty(options.TagPrefix))
        {
            failures ??= [];
            failures.Add(
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix must be set when VaultUri is set, to name the application whose keys the provider creates and lists."
            );
        }

        return failures is null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
