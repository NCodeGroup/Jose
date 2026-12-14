// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Logging;

/// <summary>
/// Holds the event identifiers of the messages the package logs. Identifiers are only appended, so a filter on one keeps
/// its meaning.
/// </summary>
internal static class EventIds
{
    /// <summary>
    /// The first identifier of the band the package logs in.
    /// </summary>
    private const int Base = 1000;

    /// <summary>
    /// A key of a fetched key set could not be imported and was skipped.
    /// </summary>
    public const int KeySkipped = Base + 1;

    /// <summary>
    /// A key set could not be refreshed, so its last good copy answered.
    /// </summary>
    public const int StaleKeySetServed = Base + 2;

    /// <summary>
    /// A key set could not be fetched and no copy could answer.
    /// </summary>
    public const int KeySetFetchFailed = Base + 3;

    /// <summary>
    /// A provider's metadata could not be refreshed, so its last good copy answered.
    /// </summary>
    public const int StaleMetadataServed = Base + 4;

    /// <summary>
    /// A provider's metadata could not be fetched and no copy could answer.
    /// </summary>
    public const int MetadataFetchFailed = Base + 5;

    /// <summary>
    /// A status list token could not be refreshed, so its last good copy answered.
    /// </summary>
    public const int StaleStatusListServed = Base + 6;

    /// <summary>
    /// A status list token could not be fetched and no copy could answer.
    /// </summary>
    public const int StatusListFetchFailed = Base + 7;
}
