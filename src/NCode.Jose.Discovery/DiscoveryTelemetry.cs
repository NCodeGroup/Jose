// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides the names under which the discovery library records the metrics and traces of its key set and provider
/// metadata fetches and lookups, so a host can subscribe to them.
/// </summary>
/// <seealso href="/guides/collect-metrics-and-traces/"/>
[PublicAPI]
public static class DiscoveryTelemetry
{
    /// <summary>
    /// The name of the meter that records the duration of each fetch and counts each lookup.
    /// </summary>
    public const string MeterName = "NCode.Jose.Discovery";

    /// <summary>
    /// The name of the activity source that starts a span for each fetch.
    /// </summary>
    public const string ActivitySourceName = "NCode.Jose.Discovery";
}
