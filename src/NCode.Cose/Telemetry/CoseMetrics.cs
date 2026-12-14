// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Telemetry;

/// <summary>
/// Holds the activity source and the duration histograms of the COSE signing, message authentication, encryption,
/// verification, decryption, countersigning and countersignature verification operations, the names of their
/// attributes, and the reading of the algorithm, message type and failure code they are tagged with.
/// </summary>
// See ADR-1635 to ADR-1638.
// The other copy of this class is CwtMetrics in the package NCode.Cwt; this copy adds the message type.
// A change to one copy is made to both.
// Each package keeps its own copy: a source file the packages shared would declare a namespace outside one of them,
// which ADR-1538 decision 5 refuses, and InternalsVisibleTo between shipped packages would couple them.
// OutcomeAttribute to Other are NCode.Jose's JoseMetrics constants of the same names, one vocabulary for every package
// (ADR-1636 decision 6), which both copies hold. A change to one is made in JoseMetrics and in each copy that holds it.
internal sealed class CoseMetrics
{
    /// <summary>
    /// The name of the attribute that holds the name of the registered COSE algorithm of the message.
    /// </summary>
    public const string AlgorithmAttribute = "ncode.cose.algorithm";

    /// <summary>
    /// The name of the attribute that holds the type of the message.
    /// </summary>
    public const string MessageTypeAttribute = "ncode.cose.message_type";

    /// <summary>
    /// The message type of a <c>COSE_Sign1</c> message.
    /// </summary>
    public const string Sign1MessageType = "sign1";

    /// <summary>
    /// The message type of a <c>COSE_Sign</c> message.
    /// </summary>
    public const string SignMessageType = "sign";

    /// <summary>
    /// The message type of a <c>COSE_Mac0</c> message.
    /// </summary>
    public const string Mac0MessageType = "mac0";

    /// <summary>
    /// The message type of a <c>COSE_Mac</c> message.
    /// </summary>
    public const string MacMessageType = "mac";

    /// <summary>
    /// The message type of a <c>COSE_Encrypt0</c> message.
    /// </summary>
    public const string Encrypt0MessageType = "encrypt0";

    /// <summary>
    /// The message type of a <c>COSE_Encrypt</c> message.
    /// </summary>
    public const string EncryptMessageType = "encrypt";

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
    public static ActivitySource ActivitySource { get; } = new(CoseTelemetry.ActivitySourceName);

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
    /// Initializes a new instance of the <see cref="CoseMetrics"/> class. A <see langword="null"/> factory records no
    /// measurement, while the spans still start.
    /// </summary>
    /// <param name="meterFactory">The <see cref="IMeterFactory"/> that creates the meter, or <see langword="null"/>
    /// when the host registers none.</param>
    public CoseMetrics(IMeterFactory? meterFactory)
    {
        var meter = meterFactory?.Create(CoseTelemetry.MeterName);

        Sign = CreateRecorder(meter, "ncode.cose.sign", "The duration of a COSE signing.");
        Mac = CreateRecorder(
            meter,
            "ncode.cose.mac",
            "The duration of a COSE message authentication."
        );
        Encrypt = CreateRecorder(meter, "ncode.cose.encrypt", "The duration of a COSE encryption.");
        Verify = CreateRecorder(meter, "ncode.cose.verify", "The duration of a COSE verification.");
        Decrypt = CreateRecorder(meter, "ncode.cose.decrypt", "The duration of a COSE decryption.");
        Countersign = CreateRecorder(
            meter,
            "ncode.cose.countersign",
            "The duration of a COSE countersigning."
        );
        VerifyCountersignatures = CreateRecorder(
            meter,
            "ncode.cose.verify_countersignatures",
            "The duration of a COSE countersignature verification."
        );
    }

    /// <summary>
    /// Gets the recorder of the COSE signings.
    /// </summary>
    public CoseOperationRecorder Sign { get; }

    /// <summary>
    /// Gets the recorder of the COSE message authentications.
    /// </summary>
    public CoseOperationRecorder Mac { get; }

    /// <summary>
    /// Gets the recorder of the COSE encryptions.
    /// </summary>
    public CoseOperationRecorder Encrypt { get; }

    /// <summary>
    /// Gets the recorder of the COSE verifications.
    /// </summary>
    public CoseOperationRecorder Verify { get; }

    /// <summary>
    /// Gets the recorder of the COSE decryptions.
    /// </summary>
    public CoseOperationRecorder Decrypt { get; }

    /// <summary>
    /// Gets the recorder of the COSE countersignings.
    /// </summary>
    public CoseOperationRecorder Countersign { get; }

    /// <summary>
    /// Gets the recorder of the COSE countersignature verifications.
    /// </summary>
    public CoseOperationRecorder VerifyCountersignatures { get; }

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
    /// Gets the attribute value for a message type.
    /// </summary>
    /// <param name="messageType">The <see cref="CoseMessageType"/>.</param>
    /// <returns>The attribute value, or <see cref="Other"/> for a type this class doesn't name.</returns>
    public static string GetMessageTypeTag(CoseMessageType messageType) =>
        messageType switch
        {
            CoseMessageType.Sign1 => Sign1MessageType,
            CoseMessageType.Sign => SignMessageType,
            CoseMessageType.Mac0 => Mac0MessageType,
            CoseMessageType.Mac => MacMessageType,
            CoseMessageType.Encrypt0 => Encrypt0MessageType,
            CoseMessageType.Encrypt => EncryptMessageType,
            _ => Other,
        };

    /// <summary>
    /// Creates the recorder of one kind of operation.
    /// </summary>
    /// <param name="meter">The <see cref="Meter"/> that creates the histogram, or <see langword="null"/> to create
    /// none.</param>
    /// <param name="spanName">The name of the span, which the histogram's name derives from.</param>
    /// <param name="description">The description of the histogram.</param>
    /// <returns>The new <see cref="CoseOperationRecorder"/>.</returns>
    private static CoseOperationRecorder CreateRecorder(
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
        return new CoseOperationRecorder(histogram, spanName);
    }
}
