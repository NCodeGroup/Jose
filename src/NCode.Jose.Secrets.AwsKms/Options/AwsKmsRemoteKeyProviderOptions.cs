// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.AwsKms.Options;

/// <summary>
/// Contains the options for the AWS Key Management Service remote key provider, bound from the
/// <see cref="DefaultSectionName"/> configuration section.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
[PublicAPI]
public sealed class AwsKmsRemoteKeyProviderOptions
{
    /// <summary>
    /// Gets the name of the configuration section the options are bound from.
    /// </summary>
    public const string DefaultSectionName = "SecretProtection:RemoteKeyProviders:AwsKms";

    /// <summary>
    /// Gets or sets the system name of the AWS region in which the provider creates and lists keys, such as
    /// <c>us-west-2</c>. When it is not set, the provider creates and lists no keys and still reads, signs with,
    /// decrypts with and destroys keys in the region each key's ARN names.
    /// </summary>
    public string? Region { get; set; }

    /// <summary>
    /// Gets or sets the prefix of the keys of the tags that the provider writes on each key it creates and reads to
    /// list and retag its keys, such as <c>my-app</c> for the tag <c>my-app:deployment</c>: 1 to 32 lowercase letters
    /// and digits in groups separated by single hyphens, beginning with a letter, and not <c>aws</c>. It names the
    /// application that owns the keys, so no other application's keys in the region are listed. It is required when
    /// <see cref="Region"/> is set.
    /// </summary>
    public string? TagPrefix { get; set; }

    /// <summary>
    /// Gets or sets the system names of the AWS regions, such as <c>us-west-2</c>, in which the provider may create
    /// keys. A <see cref="Region"/> that is not listed is refused. When it is empty, any region is allowed. A host may
    /// replace this list through post-configuration of these options.
    /// </summary>
    public List<string> AllowedRegions { get; set; } = [];

    /// <summary>
    /// Gets or sets the number of days, from 7 to 30, that AWS KMS waits before it deletes a key that the provider
    /// destroys. The default is 30.
    /// </summary>
    public int PendingWindowInDays { get; set; } = 30;
}
