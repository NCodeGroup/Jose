// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;

namespace NCode.Cose.Messages;

/// <summary>
/// Holds the rules for the header buckets of a COSE layer (RFC 9052 §3): the shape of each known parameter, the
/// placement and the understanding of critical parameters, and the buckets being disjoint.
/// </summary>
// See ADR-1409.
internal static class CoseHeaderPolicy
{
    /// <summary>
    /// The labels of the parameters that this library itself understands for <c>crit</c>.
    /// </summary>
    private static long[] UnderstoodLabels { get; } =
    [
        CoseHeaderLabels.Algorithm,
        CoseHeaderLabels.Critical,
        CoseHeaderLabels.ContentType,
        CoseHeaderLabels.KeyId,
        CoseHeaderLabels.InitializationVector,
        CoseHeaderLabels.PartialInitializationVector,
    ];

    private static CoseException Invalid(string message) =>
        new(CoseFailureCodes.InvalidHeader, message);

    /// <summary>
    /// Checks the two buckets of a received layer: disjoint, known parameters of their defined shapes, a <c>crit</c>
    /// parameter that is protected and lists protected parameters, and no layer with both an <c>IV</c> and a
    /// <c>Partial IV</c>.
    /// </summary>
    public static void ValidateRead(
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders
    )
    {
        foreach (var label in protectedHeaders.Keys)
        {
            if (unprotectedHeaders.ContainsKey(label))
                throw Invalid("A header parameter is present in both header buckets.");
        }

        foreach (var (label, value) in protectedHeaders)
            ValidateShape(label, value);

        foreach (var (label, value) in unprotectedHeaders)
            ValidateShape(label, value);

        // RFC 9052 §3.1; see ADR-1737 decision 1.
        if (
            (
                protectedHeaders.ContainsKey(CoseHeaderLabels.InitializationVector)
                || unprotectedHeaders.ContainsKey(CoseHeaderLabels.InitializationVector)
            )
            && (
                protectedHeaders.ContainsKey(CoseHeaderLabels.PartialInitializationVector)
                || unprotectedHeaders.ContainsKey(CoseHeaderLabels.PartialInitializationVector)
            )
        )
            throw Invalid("A layer carries both an IV and a Partial IV.");

        // RFC 9338 §2; see ADR-1655 decision 4.
        if (
            protectedHeaders.ContainsKey(CoseHeaderLabels.Countersignature)
            || protectedHeaders.ContainsKey(CoseHeaderLabels.Countersignature0)
        )
            throw Invalid("A countersignature parameter is not in the unprotected header bucket.");

        if (unprotectedHeaders.ContainsKey(CoseHeaderLabels.Critical))
            throw Invalid("The crit parameter is not in the protected header bucket.");

        if (protectedHeaders.TryGetValue(CoseHeaderLabels.Critical, out var critical))
        {
            foreach (var label in ReadCritical(critical))
            {
                if (!protectedHeaders.ContainsKey(label))
                    throw Invalid("The crit parameter lists a parameter that is not protected.");
            }
        }
    }

    /// <summary>
    /// Tells whether a collection of permitted algorithm identifiers holds an identifier.
    /// </summary>
    /// <param name="permitted">The identifiers the caller permits.</param>
    /// <param name="identifier">The identifier a message names.</param>
    /// <returns><see langword="true"/> when <paramref name="permitted"/> holds <paramref name="identifier"/>;
    /// otherwise, <see langword="false"/>.</returns>
    public static bool IsPermitted(IReadOnlyCollection<int> permitted, int identifier)
    {
        if (permitted.Count == 0)
            return false;

        foreach (var candidate in permitted)
        {
            if (candidate == identifier)
                return true;
        }

        return false;
    }

    /// <summary>
    /// Tells whether the labels a caller understands hold a label.
    /// </summary>
    /// <param name="understoodByCaller">The labels the caller understands.</param>
    /// <param name="label">The label a <c>crit</c> parameter lists.</param>
    /// <returns><see langword="true"/> when <paramref name="understoodByCaller"/> holds <paramref name="label"/>;
    /// otherwise, <see langword="false"/>.</returns>
    private static bool IsUnderstoodByCaller(
        IReadOnlyCollection<CoseLabel> understoodByCaller,
        CoseLabel label
    )
    {
        if (understoodByCaller.Count == 0)
            return false;

        foreach (var candidate in understoodByCaller)
        {
            if (candidate == label)
                return true;
        }

        return false;
    }

    /// <summary>
    /// Refuses a layer whose <c>crit</c> parameter lists a label that neither this library nor the caller understands.
    /// </summary>
    public static void EnsureCriticalUnderstood(
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders,
        IReadOnlyCollection<CoseLabel> understoodByCaller
    )
    {
        if (!protectedHeaders.TryGetValue(CoseHeaderLabels.Critical, out var critical))
            return;

        foreach (var label in ReadCritical(critical))
        {
            if (
                !label.IsText && Array.IndexOf(UnderstoodLabels, label.IntegerValue) >= 0
                || IsUnderstoodByCaller(understoodByCaller, label)
            )
                continue;

            throw new CoseException(
                CoseFailureCodes.CriticalHeaderNotUnderstood,
                "The message requires a header parameter that the verifier does not understand."
            );
        }
    }

    /// <summary>
    /// Checks the header parameters a caller supplies for a message to encode: the library owns <c>alg</c>, <c>IV</c>,
    /// <c>Partial IV</c> and the countersignature parameters, every value is a bounded definite-length item, and the
    /// buckets obey the rules of a received message.
    /// </summary>
    /// <param name="headers">The header parameters the caller supplies, with the name of the argument that carries
    /// them, which each exception reports as its parameter name.</param>
    /// <param name="maxNestingDepth">The deepest nesting a header value may hold, the bucket included.</param>
    /// <exception cref="ArgumentException">A parameter is owned by the library or invalid.</exception>
    // Each bucket is the copy its options, signer or recipient made when it was set, never null; see ADR-1683.
    public static void ValidateWrite(CoseHeaderArgument headers, int maxNestingDepth)
    {
        var (protectedHeaders, unprotectedHeaders, parameterName) = headers;

        foreach (var bucket in new[] { protectedHeaders, unprotectedHeaders })
        {
            foreach (var (label, value) in bucket)
            {
                if (
                    !label.IsText
                    && label.IntegerValue
                        is CoseHeaderLabels.Algorithm
                            or CoseHeaderLabels.InitializationVector
                            or CoseHeaderLabels.PartialInitializationVector
                            or CoseHeaderLabels.Countersignature
                            or CoseHeaderLabels.Countersignature0
                )
                    throw new ArgumentException(
                        "The alg, IV, Partial IV and countersignature header parameters are set by the library.",
                        parameterName
                    );

                CborMapWriter.ValidateValue(value, maxNestingDepth - 1, parameterName);
            }
        }

        try
        {
            ValidateRead(protectedHeaders, unprotectedHeaders);
        }
        catch (CoseException exception)
        {
            throw new ArgumentException(
                "The header parameters do not satisfy the rules for COSE header buckets.",
                parameterName,
                exception
            );
        }
    }

    /// <summary>
    /// Resolves the algorithm of a message body or signature layer. The algorithm must be in the protected bucket, must
    /// be one the caller permits, and must be a registered algorithm of the kind the layer needs; the permitted check
    /// runs before the catalog is consulted.
    /// </summary>
    /// <exception cref="CoseException">The algorithm is missing, unprotected, not permitted, unregistered or of another
    /// kind.</exception>
    public static CoseAlgorithmBinding ResolveLayerAlgorithm(
        ParsedCoseLayer layer,
        IReadOnlyCollection<int> permitted,
        CoseAlgorithmKind kind,
        ICoseAlgorithmCatalog catalog
    )
    {
        if (!layer.Protected.TryGetValue(CoseHeaderLabels.Algorithm, out var value))
        {
            throw layer.Unprotected.ContainsKey(CoseHeaderLabels.Algorithm)
                ? new CoseException(
                    CoseFailureCodes.UnprotectedAlgorithm,
                    "The algorithm of the message is not in the protected header bucket."
                )
                : Invalid("The message names no algorithm.");
        }

        if (value.TryGetTextString(out _))
            throw new CoseException(
                CoseFailureCodes.UnsupportedAlgorithm,
                "The message names its algorithm with text, which is not supported."
            );

        if (
            !value.TryGetInt64(out var identifier)
            || identifier is < int.MinValue or > int.MaxValue
            || !IsPermitted(permitted, (int)identifier)
        )
            throw new CoseException(
                CoseFailureCodes.AlgorithmNotPermitted,
                "The algorithm of the message is not permitted."
            );

        if (!catalog.TryGet((int)identifier, out var binding) || binding.Algorithm.Kind != kind)
            throw new CoseException(
                CoseFailureCodes.UnsupportedAlgorithm,
                "The algorithm of the message is not registered for this use."
            );

        return binding;
    }

    private static List<CoseLabel> ReadCritical(CoseValue value)
    {
        if (!value.TryGetArray(out var elements) || elements.Count == 0)
            throw Invalid("The crit parameter is not a non-empty array.");

        var labels = new List<CoseLabel>(elements.Count);
        foreach (var element in elements)
        {
            if (element.TryGetInt64(out var integer))
            {
                var integerLabel = new CoseLabel(integer);
                labels.Add(integerLabel);
            }
            else if (element.TryGetTextString(out var text))
            {
                var textLabel = new CoseLabel(text);
                labels.Add(textLabel);
            }
            else
            {
                throw Invalid(
                    "The crit parameter lists a label that is neither an integer nor text."
                );
            }
        }

        return labels;
    }

    private static void ValidateShape(CoseLabel label, CoseValue value)
    {
        if (label.IsText)
            return;

        switch (label.IntegerValue)
        {
            case CoseHeaderLabels.Algorithm:
                if (!value.TryGetInt64(out _) && !value.TryGetTextString(out _))
                    throw Invalid("The alg parameter is neither an integer nor text.");

                break;
            case CoseHeaderLabels.Critical:
                _ = ReadCritical(value);
                break;
            case CoseHeaderLabels.ContentType:
            case CoseHeaderLabels.Type:
                if (
                    !(value.TryGetInt64(out var number) && number >= 0)
                    && !value.TryGetTextString(out _)
                )
                    throw Invalid(
                        "A content type or typ parameter is neither an unsigned integer nor text."
                    );

                break;
            case CoseHeaderLabels.KeyId:
            case CoseHeaderLabels.InitializationVector:
            case CoseHeaderLabels.PartialInitializationVector:
                if (!value.TryGetByteString(out _))
                    throw Invalid("A kid, IV or Partial IV parameter is not a byte string.");

                break;
            // RFC 9338 §2; see ADR-1655 decision 4.
            case CoseHeaderLabels.Countersignature:
                if (!CoseCountersignatures.IsFullValue(value))
                    throw Invalid(CoseCountersignatures.InvalidFullValueMessage);

                break;
            case CoseHeaderLabels.Countersignature0:
                if (!value.TryGetByteString(out _))
                    throw Invalid(CoseCountersignatures.InvalidAbbreviatedValueMessage);

                break;
            // RFC 9360 §2; see ADR-1654.
            case CoseHeaderLabels.X509Chain:
                if (!CoseX509Headers.IsChain(value))
                    throw Invalid(
                        "The x5chain parameter is neither a byte string nor an array of two or more byte strings."
                    );

                break;
            // An x5bag has the shape of an x5chain, RFC 9360's COSE_X509; see ADR-1730.
            case CoseHeaderLabels.X509Bag:
                if (!CoseX509Headers.IsChain(value))
                    throw Invalid(
                        "The x5bag parameter is neither a byte string nor an array of two or more byte strings."
                    );

                break;
            case CoseHeaderLabels.X509Thumbprint:
                if (!CoseX509Headers.IsThumbprint(value))
                    throw Invalid(
                        "The x5t parameter is not an array of a hash algorithm and a byte string."
                    );

                break;
            case CoseHeaderLabels.X509Url:
                if (!value.TryGetTextString(out _))
                    throw Invalid("The x5u parameter is not text.");

                break;
            // RFC 9597 §2; see ADR-1731 decision 1.
            case CoseHeaderLabels.CwtClaims:
                if (!IsClaimsMap(value))
                    throw Invalid(
                        "The CWT Claims parameter is not a map whose labels are integers or text."
                    );

                break;
        }
    }

    /// <summary>
    /// Tells whether a header value is a map whose labels are integers or text strings, as the <c>CWT Claims</c>
    /// parameter must be (RFC 9597 §2).
    /// </summary>
    /// <param name="value">The value of the parameter.</param>
    /// <returns><see langword="true"/> when <paramref name="value"/> is such a map; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool IsClaimsMap(CoseValue value)
    {
        if (!value.IsMap)
            return false;

        // The value was read within the nesting limit with its header bucket, so its map is not limited again.
        var reader = CborGuard.NewReader(value.EncodedValue);
        try
        {
            // Called only for its CoseException on a label that is neither an integer nor text, or that repeats.
            _ = CborGuard.ReadMap(reader, int.MaxValue);
            return true;
        }
        catch (CoseException)
        {
            return false;
        }
    }
}
