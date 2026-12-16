// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Jose.Telemetry;

/// <summary>
/// Holds the activity source and the duration histograms of the signing, verification, encryption and decryption
/// operations, and the names of their attributes.
/// </summary>
// See ADR-1635 to ADR-1637.
// AlgorithmAttribute to Other are the vocabulary of every package (ADR-1636 decision 6), and other packages copy them,
// since this class is internal: JwtMetrics in NCode.Jwt and SdJwtMetrics in NCode.Jwt.SdJwt copy each of them but
// EncryptionAlgorithmAttribute, CoseMetrics in NCode.Cose and CwtMetrics in NCode.Cwt copy OutcomeAttribute to Other,
// and DiscoveryMetrics in NCode.Jose.Discovery copies OutcomeAttribute, ErrorTypeAttribute, Success, Failure and Other.
// A change to one is made in each copy that holds it.
internal sealed class JoseMetrics
{
    /// <summary>
    /// The name of the attribute that holds the name of the algorithm that signs or verifies, or the key management
    /// algorithm that encrypts or decrypts.
    /// </summary>
    public const string AlgorithmAttribute = "ncode.jose.algorithm";

    /// <summary>
    /// The name of the attribute that holds the name of the content encryption algorithm.
    /// </summary>
    public const string EncryptionAlgorithmAttribute = "ncode.jose.encryption_algorithm";

    /// <summary>
    /// The name of the attribute that holds the outcome of the operation.
    /// </summary>
    public const string OutcomeAttribute = "ncode.jose.outcome";

    /// <summary>
    /// The name of the attribute that holds the full type name of the exception that failed the operation.
    /// </summary>
    public const string ErrorTypeAttribute = "error.type";

    /// <summary>
    /// The outcome of an operation that completed.
    /// </summary>
    public const string Success = "success";

    /// <summary>
    /// The outcome of an operation that failed.
    /// </summary>
    public const string Failure = "failure";

    /// <summary>
    /// The outcome of an operation that its caller canceled.
    /// </summary>
    public const string Canceled = "canceled";

    /// <summary>
    /// The value of an attribute for an algorithm or an exception type that has no name or code to record.
    /// </summary>
    public const string Other = "_OTHER";

    /// <summary>
    /// Gets the activity source that starts a span for each operation.
    /// </summary>
    public static ActivitySource ActivitySource { get; } = new(JoseTelemetry.ActivitySourceName);

    /// <summary>
    /// Gets the advice that gives each duration histogram its bucket boundaries, in seconds.
    /// </summary>
    private static InstrumentAdvice<double> DurationAdvice { get; } =
        new()
        {
            HistogramBucketBoundaries =
            [
                0.0001,
                0.00025,
                0.0005,
                0.001,
                0.0025,
                0.005,
                0.01,
                0.025,
                0.05,
                0.1,
                0.25,
                0.5,
                1,
                2.5,
                5,
                10,
            ],
        };

    /// <summary>
    /// Initializes a new instance of the <see cref="JoseMetrics"/> class. A <see langword="null"/> factory records no
    /// measurement, while the spans still start.
    /// </summary>
    /// <param name="meterFactory">The <see cref="IMeterFactory"/> that creates the meter, or <see langword="null"/>
    /// when the host registers none.</param>
    public JoseMetrics(IMeterFactory? meterFactory)
    {
        var meter = meterFactory?.Create(JoseTelemetry.MeterName);

        Sign = CreateRecorder(meter, "ncode.jose.sign", "The duration of a JWS signing.");
        Verify = CreateRecorder(meter, "ncode.jose.verify", "The duration of a JWS verification.");
        Encrypt = CreateRecorder(meter, "ncode.jose.encrypt", "The duration of a JWE encryption.");
        Decrypt = CreateRecorder(meter, "ncode.jose.decrypt", "The duration of a JWE decryption.");
    }

    /// <summary>
    /// Gets the recorder of the JWS signing operations.
    /// </summary>
    public JoseOperationRecorder Sign { get; }

    /// <summary>
    /// Gets the recorder of the JWS verification operations.
    /// </summary>
    public JoseOperationRecorder Verify { get; }

    /// <summary>
    /// Gets the recorder of the JWE encryption operations.
    /// </summary>
    public JoseOperationRecorder Encrypt { get; }

    /// <summary>
    /// Gets the recorder of the JWE decryption operations.
    /// </summary>
    public JoseOperationRecorder Decrypt { get; }

    /// <summary>
    /// Creates the recorder of one kind of operation.
    /// </summary>
    /// <param name="meter">The <see cref="Meter"/> that creates the histogram, or <see langword="null"/> to create
    /// none.</param>
    /// <param name="spanName">The name of the span, which the histogram's name derives from.</param>
    /// <param name="description">The description of the histogram.</param>
    /// <returns>The new <see cref="JoseOperationRecorder"/>.</returns>
    private static JoseOperationRecorder CreateRecorder(
        Meter? meter,
        string spanName,
        string description
    )
    {
        var histogram = meter?.CreateHistogram(
            $"{spanName}.duration",
            unit: "s",
            description,
            tags: null,
            DurationAdvice
        );
        return new JoseOperationRecorder(histogram, spanName);
    }
}
