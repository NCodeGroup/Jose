// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;

namespace NCode.Jose.Discovery.Logging;

/// <summary>
/// Holds the source-generated log methods of the package. Each address is written without its query.
/// </summary>
internal static partial class Log
{
    /// <summary>
    /// Logs that a key of a fetched key set was skipped because it could not be imported.
    /// </summary>
    [LoggerMessage(
        EventId = EventIds.KeySkipped,
        Level = LogLevel.Debug,
        Message = "Skipped the key {KeyId} of type {KeyType} in the key set at {Address}: it could not be imported."
    )]
    public static partial void KeySkipped(
        this ILogger logger,
        string? keyId,
        string? keyType,
        string address,
        Exception exception
    );

    /// <summary>
    /// Logs that a key set could not be refreshed and its last good copy answers.
    /// </summary>
    [LoggerMessage(
        EventId = EventIds.StaleKeySetServed,
        Level = LogLevel.Warning,
        Message = "The key set at {Address} could not be refreshed ({FailureCode}); its last good copy answers until {StaleUntil}."
    )]
    public static partial void StaleKeySetServed(
        this ILogger logger,
        string address,
        string failureCode,
        DateTimeOffset staleUntil
    );

    /// <summary>
    /// Logs that a key set could not be fetched.
    /// </summary>
    [LoggerMessage(
        EventId = EventIds.KeySetFetchFailed,
        Level = LogLevel.Error,
        Message = "The key set at {Address} could not be fetched ({FailureCode})."
    )]
    public static partial void KeySetFetchFailed(
        this ILogger logger,
        string address,
        string failureCode,
        Exception exception
    );

    /// <summary>
    /// Logs that a provider's metadata could not be refreshed and its last good copy answers.
    /// </summary>
    [LoggerMessage(
        EventId = EventIds.StaleMetadataServed,
        Level = LogLevel.Warning,
        Message = "The provider metadata at {Address} could not be refreshed ({FailureCode}); its last good copy answers until {StaleUntil}."
    )]
    public static partial void StaleMetadataServed(
        this ILogger logger,
        string address,
        string failureCode,
        DateTimeOffset staleUntil
    );

    /// <summary>
    /// Logs that a provider's metadata could not be fetched.
    /// </summary>
    [LoggerMessage(
        EventId = EventIds.MetadataFetchFailed,
        Level = LogLevel.Error,
        Message = "The provider metadata at {Address} could not be fetched ({FailureCode})."
    )]
    public static partial void MetadataFetchFailed(
        this ILogger logger,
        string address,
        string failureCode,
        Exception exception
    );

    /// <summary>
    /// Logs that a status list token could not be refreshed and its last good copy answers.
    /// </summary>
    [LoggerMessage(
        EventId = EventIds.StaleStatusListServed,
        Level = LogLevel.Warning,
        Message = "The status list token at {Address} could not be refreshed ({FailureCode}); its last good copy answers until {StaleUntil}."
    )]
    public static partial void StaleStatusListServed(
        this ILogger logger,
        string address,
        string failureCode,
        DateTimeOffset staleUntil
    );

    /// <summary>
    /// Logs that a status list token could not be fetched.
    /// </summary>
    [LoggerMessage(
        EventId = EventIds.StatusListFetchFailed,
        Level = LogLevel.Error,
        Message = "The status list token at {Address} could not be fetched ({FailureCode})."
    )]
    public static partial void StatusListFetchFailed(
        this ILogger logger,
        string address,
        string failureCode,
        Exception exception
    );
}
