// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.RemoteKeys;

/// <summary>
/// Contains the prefix of the group name of every key the server creates in a key management service; a provider lists
/// only the keys whose group carries it, so the sweep never sees a key the server did not create.
/// </summary>
// See [NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md).
[PublicAPI]
public static class RemoteKeyGroupNames
{
    /// <summary>
    /// Contains the prefix that begins every group name.
    /// </summary>
    public const string Prefix = "ncid-";
}
