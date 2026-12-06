// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace NCode.Jose.Secrets.GoogleCloudKms.Options;

/// <summary>
/// Validates the Google Cloud Key Management Service remote key provider options when the host starts, so a malformed
/// key ring name, or a label prefix that is malformed or missing beside a key ring, stops the host instead of failing
/// the first time a key is created. A provider without a key ring registers, and creates and lists no keys.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md) and [NCodeGroup/identity ADR-1137](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1137-configuration-binds-strictly-and-every-option-timer-period-and-retention-is-validated-at-startup.md) (configuration is validated at startup).
internal sealed partial class GoogleCloudKmsRemoteKeyProviderOptionsValidator
    : IValidateOptions<GoogleCloudKmsRemoteKeyProviderOptions>
{
    private const int MaximumLabelPrefixLength = 32;

    // '\z' rather than '$', which also matches before a trailing newline.
    [GeneratedRegex(@"^[a-z][a-z0-9]*(-[a-z0-9]+)*\z")]
    private static partial Regex LabelPrefixPattern();

    /// <inheritdoc />
    public ValidateOptionsResult Validate(
        string? name,
        GoogleCloudKmsRemoteKeyProviderOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string>? failures = null;

        if (!string.IsNullOrEmpty(options.KeyRing))
        {
            if (!GoogleCloudKmsKeyName.IsKeyRingName(options.KeyRing))
            {
                failures ??= [];
                failures.Add(
                    "SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing must be the resource name of a Cloud KMS key ring, such as projects/my-project/locations/us-central1/keyRings/my-key-ring."
                );
            }
            else if (options.AllowedLocations.Count > 0)
            {
                var location = GoogleCloudKmsKeyName.GetLocation(options.KeyRing);
                if (!options.AllowedLocations.Contains(location, StringComparer.Ordinal))
                {
                    var allowedLocationsText = string.Join(", ", options.AllowedLocations);
                    failures ??= [];
                    failures.Add(
                        $"SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing must be in one of the allowed Cloud KMS locations: {allowedLocationsText}."
                    );
                }
            }

            if (string.IsNullOrEmpty(options.LabelPrefix))
            {
                failures ??= [];
                failures.Add(
                    "SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix must be set when KeyRing is set, to name the application whose keys the provider creates and lists."
                );
            }
        }

        if (
            !string.IsNullOrEmpty(options.LabelPrefix)
            && (
                options.LabelPrefix.Length > MaximumLabelPrefixLength
                || !LabelPrefixPattern().IsMatch(options.LabelPrefix)
            )
        )
        {
            failures ??= [];
            failures.Add(
                $"SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix must be 1 to {MaximumLabelPrefixLength} lowercase letters and digits in groups separated by single hyphens, beginning with a letter, such as my-app."
            );
        }

        return failures is null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
