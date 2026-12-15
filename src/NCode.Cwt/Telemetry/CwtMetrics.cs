// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using NCode.Cose;
using NCode.Cose.Algorithms;

namespace NCode.Cwt.Telemetry;

/// <summary>
/// Holds the activity source and the duration histograms of the CWT issuance, countersigning, encryption and validation
/// operations, the names of their attributes, and the reading of the algorithm and failure code they are tagged with.
/// </summary>
// See ADR-1635 to ADR-1638.
// The other copy of this class is CoseMetrics in the package NCode.Cose, which adds the message type.
// A change to one copy is made to both.
// Each package keeps its own copy: a source file the packages shared would declare a namespace outside one of them,
// which ADR-1538 decision 5 refuses, and InternalsVisibleTo between shipped packages would couple them.
// OutcomeAttribute to Other are NCode.Jose's JoseMetrics constants of the same names, one vocabulary for every package
// (ADR-1636 decision 6), which both copies hold. A change to one is made in JoseMetrics and in each copy that holds it.
internal sealed class CwtMetrics
{
    /// <summary>
    /// The name of the attribute that holds the name of the registered COSE algorithm of the token's outermost layer.
    /// </summary>
    public const string AlgorithmAttribute = "ncode.cose.algorithm";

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
    /// The value of an attribute for an algorithm or an exception type that has no code to record.
    /// </summary>
    public const string Other = "_OTHER";

    /// <summary>
    /// Gets the activity source that starts a span for each operation.
    /// </summary>
    public static ActivitySource ActivitySource { get; } = new(CwtTelemetry.ActivitySourceName);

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
    /// Initializes a new instance of the <see cref="CwtMetrics"/> class. A <see langword="null"/> factory records no
    /// measurement, while the spans still start.
    /// </summary>
    /// <param name="meterFactory">The <see cref="IMeterFactory"/> that creates the meter, or <see langword="null"/>
    /// when the host registers none.</param>
    public CwtMetrics(IMeterFactory? meterFactory)
    {
        var meter = meterFactory?.Create(CwtTelemetry.MeterName);

        Issue = CreateRecorder(meter, "ncode.cwt.issue", "The duration of a CWT issuance.");
        Validate = CreateRecorder(meter, "ncode.cwt.validate", "The duration of a CWT validation.");

        // See ADR-1670 decision 6.
        Countersign = CreateRecorder(
            meter,
            "ncode.cwt.countersign",
            "The duration of a CWT countersigning."
        );

        // See ADR-1680 decision 5.
        Encrypt = CreateRecorder(meter, "ncode.cwt.encrypt", "The duration of a CWT encryption.");
    }

    /// <summary>
    /// Gets the recorder of the CWT issuances.
    /// </summary>
    public CwtOperationRecorder Issue { get; }

    /// <summary>
    /// Gets the recorder of the CWT validations.
    /// </summary>
    public CwtOperationRecorder Validate { get; }

    /// <summary>
    /// Gets the recorder of the CWT countersignings.
    /// </summary>
    public CwtOperationRecorder Countersign { get; }

    /// <summary>
    /// Gets the recorder of the CWT encryptions.
    /// </summary>
    public CwtOperationRecorder Encrypt { get; }

    /// <summary>
    /// Gets the machine-readable code of an exception: the code of a <see cref="CoseException"/>, or
    /// <see langword="null"/> for any other exception.
    /// </summary>
    /// <param name="exception">The <see cref="Exception"/>.</param>
    /// <returns>The failure code, or <see langword="null"/>.</returns>
    public static string? GetFailureCode(Exception exception) =>
        exception is CoseException coseException ? coseException.FailureCode : null;

    /// <summary>
    /// Gets the attribute value for an algorithm identifier: the name of the algorithm the catalog registers under it,
    /// or <see cref="Other"/> when it registers none.
    /// </summary>
    /// <param name="catalog">The registered COSE algorithms.</param>
    /// <param name="identifier">The algorithm identifier, or <see langword="null"/> when there is none.</param>
    /// <returns>The attribute value.</returns>
    public static string GetAlgorithmTag(ICoseAlgorithmCatalog catalog, int? identifier) =>
        identifier is { } value && catalog.TryGet(value, out var binding)
            ? binding.Algorithm.Name
            : Other;

    /// <summary>
    /// Gets the attribute value for the algorithm a protected header bucket names, or <see cref="Other"/> when it names
    /// none that the catalog registers.
    /// </summary>
    /// <param name="catalog">The registered COSE algorithms.</param>
    /// <param name="protectedHeaders">The protected header parameters of a layer of the message.</param>
    /// <returns>The attribute value.</returns>
    public static string GetHeaderAlgorithmTag(
        ICoseAlgorithmCatalog catalog,
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders
    )
    {
        int? identifier =
            protectedHeaders.TryGetValue(CoseHeaderLabels.Algorithm, out var value)
            && value.TryGetInt64(out var number)
            && number is >= int.MinValue and <= int.MaxValue
                ? (int)number
                : null;
        return GetAlgorithmTag(catalog, identifier);
    }

    /// <summary>
    /// Creates the recorder of one kind of operation.
    /// </summary>
    /// <param name="meter">The <see cref="Meter"/> that creates the histogram, or <see langword="null"/> to create
    /// none.</param>
    /// <param name="spanName">The name of the span, which the histogram's name derives from.</param>
    /// <param name="description">The description of the histogram.</param>
    /// <returns>The new <see cref="CwtOperationRecorder"/>.</returns>
    private static CwtOperationRecorder CreateRecorder(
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
        return new CwtOperationRecorder(histogram, spanName);
    }
}
