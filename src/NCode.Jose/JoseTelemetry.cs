// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose;

/// <summary>
/// Provides the names under which the JOSE library records the metrics and traces of its signing, verification,
/// encryption and decryption, so a host can subscribe to them.
/// </summary>
/// <seealso href="/guides/collect-metrics-and-traces/"/>
[PublicAPI]
public static class JoseTelemetry
{
    /// <summary>
    /// The name of the meter that records the duration of each signing, verification, encryption and decryption.
    /// </summary>
    public const string MeterName = "NCode.Jose";

    /// <summary>
    /// The name of the activity source that starts a span for each signing, verification, encryption and decryption.
    /// </summary>
    public const string ActivitySourceName = "NCode.Jose";
}
