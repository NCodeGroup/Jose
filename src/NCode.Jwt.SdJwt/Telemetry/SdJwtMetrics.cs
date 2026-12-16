// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Text.Json;
using NCode.Jose;
using NCode.Jose.Algorithms;

namespace NCode.Jwt.SdJwt.Telemetry;

/// <summary>
/// Holds the activity source and the duration histograms of the SD-JWT issuance, presentation and verification
/// operations, the names of their attributes, and the reading of the algorithm and failure code they are tagged with.
/// </summary>
// See ADR-1635 to ADR-1637.
// The other copy of this class is JwtMetrics in the package NCode.Jwt; this copy adds the SD-JWT readings.
// A change to one copy is made to both.
// Each package keeps its own copy: a source file the packages shared would declare a namespace outside one of them,
// which ADR-1538 decision 5 refuses, and InternalsVisibleTo between shipped packages would couple them.
// AlgorithmAttribute to Other are NCode.Jose's JoseMetrics constants of the same names, one vocabulary for every
// package (ADR-1636 decision 6), which JwtMetrics and SdJwtMetrics both hold. CoseMetrics in NCode.Cose and CwtMetrics
// in NCode.Cwt copy OutcomeAttribute to Other of them, and DiscoveryMetrics in NCode.Jose.Discovery copies
// OutcomeAttribute, ErrorTypeAttribute, Success, Failure and Other. A change to one is made in JoseMetrics and in each
// copy that holds it.
internal sealed class SdJwtMetrics
{
    /// <summary>
    /// The name of the attribute that holds the name of the algorithm of the token's outermost header.
    /// </summary>
    public const string AlgorithmAttribute = "ncode.jose.algorithm";

    /// <summary>
    /// The name of the attribute that holds the outcome of the operation.
    /// </summary>
    public const string OutcomeAttribute = "ncode.jose.outcome";

    /// <summary>
    /// The name of the attribute that holds the failure's code or the full type name of the exception that ended the
    /// operation.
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
    public static ActivitySource ActivitySource { get; } = new(SdJwtTelemetry.ActivitySourceName);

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
    /// Initializes a new instance of the <see cref="SdJwtMetrics"/> class. A <see langword="null"/> factory records no
    /// measurement, while the spans still start.
    /// </summary>
    /// <param name="meterFactory">The <see cref="IMeterFactory"/> that creates the meter, or <see langword="null"/>
    /// when the host registers none.</param>
    public SdJwtMetrics(IMeterFactory? meterFactory)
    {
        var meter = meterFactory?.Create(SdJwtTelemetry.MeterName);

        Issue = CreateRecorder(
            meter,
            "ncode.jwt.sd_jwt.issue",
            "The duration of an SD-JWT issuance."
        );
        Present = CreateRecorder(
            meter,
            "ncode.jwt.sd_jwt.present",
            "The duration of an SD-JWT presentation."
        );
        Verify = CreateRecorder(
            meter,
            "ncode.jwt.sd_jwt.verify",
            "The duration of an SD-JWT verification."
        );
    }

    /// <summary>
    /// Gets the recorder of the SD-JWT issuances.
    /// </summary>
    public SdJwtOperationRecorder Issue { get; }

    /// <summary>
    /// Gets the recorder of the SD-JWT presentations.
    /// </summary>
    public SdJwtOperationRecorder Present { get; }

    /// <summary>
    /// Gets the recorder of the SD-JWT verifications.
    /// </summary>
    public SdJwtOperationRecorder Verify { get; }

    /// <summary>
    /// Gets the machine-readable code of an exception: the code of an <see cref="SdJwtException"/>, or
    /// <see langword="null"/> for any other exception.
    /// </summary>
    /// <param name="exception">The <see cref="Exception"/>.</param>
    /// <returns>The failure code, or <see langword="null"/>.</returns>
    public static string? GetFailureCode(Exception exception) =>
        exception is SdJwtException sdJwtException ? sdJwtException.FailureCode : null;

    /// <summary>
    /// Gets the attribute value for the <c>alg</c> of a presentation's issuer-signed JWT, the text before its first
    /// <c>~</c>, or <see cref="Other"/> when it can't be parsed or names no registered algorithm.
    /// </summary>
    /// <param name="serializer">The <see cref="IJoseSerializer"/> that parses the issuer-signed JWT.</param>
    /// <param name="algorithms">The registered algorithms.</param>
    /// <param name="presentation">The presentation, or <see langword="null"/>.</param>
    /// <returns>The attribute value.</returns>
    public static string GetPresentationAlgorithmTag(
        IJoseSerializer serializer,
        IAlgorithmCollection algorithms,
        string? presentation
    )
    {
        if (presentation is null)
            return Other;

        var separator = presentation.IndexOf('~', StringComparison.Ordinal);
        var issuerSignedJwt = separator < 0 ? presentation : presentation[..separator];
        return GetHeaderAlgorithmTag(serializer, algorithms, issuerSignedJwt);
    }

    /// <summary>
    /// Gets the attribute value for an algorithm name: the name of the registered signature or key management
    /// algorithm, or <see cref="Other"/> when no such algorithm is registered.
    /// </summary>
    /// <param name="algorithms">The registered algorithms.</param>
    /// <param name="algorithmName">The algorithm name, or <see langword="null"/> when there is none.</param>
    /// <returns>The attribute value.</returns>
    public static string GetAlgorithmTag(IAlgorithmCollection algorithms, string? algorithmName) =>
        algorithmName is not null
        && algorithms.TryGetKeyedAlgorithm(algorithmName, out var algorithm, out _)
            ? algorithm.Name
            : Other;

    /// <summary>
    /// Gets the attribute value for the <c>alg</c> of a token's outermost header, or <see cref="Other"/> when the
    /// token can't be parsed or its header names no registered algorithm.
    /// </summary>
    /// <param name="serializer">The <see cref="IJoseSerializer"/> that parses the token.</param>
    /// <param name="algorithms">The registered algorithms.</param>
    /// <param name="token">The token, or <see langword="null"/>.</param>
    /// <returns>The attribute value.</returns>
    public static string GetHeaderAlgorithmTag(
        IJoseSerializer serializer,
        IAlgorithmCollection algorithms,
        string? token
    )
    {
        if (token is null)
            return Other;

        JsonElement header;
        try
        {
            header = serializer.Parse(token).Header;
        }
        // A token that doesn't parse names no algorithm; the operation reports why.
        catch (Exception)
        {
            return Other;
        }

        var algorithmName =
            header.ValueKind == JsonValueKind.Object
            && header.TryGetProperty(JoseClaimNames.Header.Alg, out var value)
            && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
        return GetAlgorithmTag(algorithms, algorithmName);
    }

    /// <summary>
    /// Creates the recorder of one kind of operation.
    /// </summary>
    /// <param name="meter">The <see cref="Meter"/> that creates the histogram, or <see langword="null"/> to create
    /// none.</param>
    /// <param name="spanName">The name of the span, which the histogram's name derives from.</param>
    /// <param name="description">The description of the histogram.</param>
    /// <returns>The new <see cref="SdJwtOperationRecorder"/>.</returns>
    private static SdJwtOperationRecorder CreateRecorder(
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
        return new SdJwtOperationRecorder(histogram, spanName);
    }
}
