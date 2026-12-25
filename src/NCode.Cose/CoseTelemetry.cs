// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Provides the names under which the COSE library records the metrics and traces of its signing, message
/// authentication, encryption, verification and decryption, so a host can subscribe to them.
/// </summary>
/// <seealso href="/guides/collect-metrics-and-traces/"/>
[PublicAPI]
public static class CoseTelemetry
{
    /// <summary>
    /// The name of the meter that records the duration of each COSE signing, message authentication, encryption,
    /// verification and decryption.
    /// </summary>
    public const string MeterName = "NCode.Cose";

    /// <summary>
    /// The name of the activity source that starts a span for each COSE signing, message authentication, encryption,
    /// verification and decryption.
    /// </summary>
    public const string ActivitySourceName = "NCode.Cose";
}
