// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// A logger provider that keeps every entry its loggers write, so a test reads what was logged.
/// </summary>
internal sealed class ListLoggerProvider : ILoggerProvider
{
    /// <summary>
    /// Gets the entries written so far.
    /// </summary>
    public ConcurrentQueue<(
        EventId EventId,
        LogLevel Level,
        string Message,
        Exception? Exception
    )> Entries { get; } = new();

    /// <inheritdoc />
    public ILogger CreateLogger(string categoryName) => new ListLogger(this);

    /// <inheritdoc />
    public void Dispose() { }

    private sealed class ListLogger(ListLoggerProvider provider) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            var message = formatter(state, exception);
            provider.Entries.Enqueue((eventId, logLevel, message, exception));
        }
    }
}
