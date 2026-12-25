// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.SdJwt;

/// <summary>
/// Provides the names under which the SD-JWT library records the metrics and traces of its issuance, presentation and
/// verification, so a host can subscribe to them.
/// </summary>
/// <seealso href="/guides/collect-metrics-and-traces/"/>
[PublicAPI]
public static class SdJwtTelemetry
{
    /// <summary>
    /// The name of the meter that records the duration of each SD-JWT issuance, presentation and verification.
    /// </summary>
    public const string MeterName = "NCode.Jwt.SdJwt";

    /// <summary>
    /// The name of the activity source that starts a span for each SD-JWT issuance, presentation and verification.
    /// </summary>
    public const string ActivitySourceName = "NCode.Jwt.SdJwt";
}
