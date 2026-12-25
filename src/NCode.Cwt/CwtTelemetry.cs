// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Cwt;

/// <summary>
/// Provides the names under which the CWT library records the metrics and traces of its issuance and validation, so a
/// host can subscribe to them.
/// </summary>
/// <seealso href="/guides/collect-metrics-and-traces/"/>
[PublicAPI]
public static class CwtTelemetry
{
    /// <summary>
    /// The name of the meter that records the duration of each CWT issuance and validation.
    /// </summary>
    public const string MeterName = "NCode.Cwt";

    /// <summary>
    /// The name of the activity source that starts a span for each CWT issuance and validation.
    /// </summary>
    public const string ActivitySourceName = "NCode.Cwt";
}
