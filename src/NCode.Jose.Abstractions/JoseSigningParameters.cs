// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose.Credentials;

namespace NCode.Jose;

/// <summary>
/// Contains the parameters that are required when encoding a JWS token, for any serialization format. The compact
/// serialization is the degenerate case of exactly one signature with no unprotected header; the flattened and general
/// JSON serializations additionally support unprotected header members, and the general JSON serialization supports
/// multiple signatures.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1686.
[PublicAPI]
public sealed class JoseSigningParameters
{
    /// <summary>
    /// Initializes a new instance of the <see cref="JoseSigningParameters"/> class. The <see cref="Signatures"/>
    /// property must be set via an object initializer.
    /// </summary>
    public JoseSigningParameters() { }

    /// <summary>
    /// Initializes a new instance of the <see cref="JoseSigningParameters"/> class with a single signature.
    /// </summary>
    /// <param name="signature">The single signature to produce.</param>
    [SetsRequiredMembers]
    public JoseSigningParameters(JoseSignatureParameters signature)
    {
        Signatures = [signature];
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JoseSigningParameters"/> class with a single signature using the
    /// specified credentials and default per-signature parameters.
    /// </summary>
    /// <param name="signingCredentials">The credentials used to produce the single signature.</param>
    [SetsRequiredMembers]
    public JoseSigningParameters(JoseSigningCredentials signingCredentials)
        : this(new JoseSignatureParameters(signingCredentials)) { }

    /// <summary>
    /// Gets the serialization format to produce. The default value is <see cref="JoseSerializationFormat.Compact"/>.
    /// The <see cref="JoseSerializationFormat.Compact"/> and <see cref="JoseSerializationFormat.Flattened"/> formats
    /// require exactly one signature.
    /// </summary>
    public JoseSerializationFormat Format { get; init; } = JoseSerializationFormat.Compact;

    /// <summary>
    /// Gets a value indicating whether the payload should be base64url encoded (default). When <c>false</c>, the
    /// unencoded-payload option from <c>RFC 7797</c> is used and the <c>b64</c> header is emitted (and marked critical)
    /// in every signature's protected header. The payload is shared by all signatures, so this applies token-wide.
    /// </summary>
    public bool EncodePayload { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether the payload should be omitted (detached) from the encoded token. See
    /// <c>RFC 7515</c> Appendix F for more information.
    /// </summary>
    public bool DetachPayload { get; init; }

    /// <summary>
    /// Gets the options that control JSON serialization behavior when encoding a strongly-typed payload. Their resolver
    /// must supply the payload's type, such as a source-generated context the caller adds to their
    /// <c>TypeInfoResolverChain</c>: options without a resolver throw <see cref="InvalidOperationException"/>, and
    /// a type no resolver supplies <see cref="NotSupportedException"/>, when the payload is encoded. The default value
    /// is <c>null</c>, which uses the serializer's configured options; they resolve the JOSE types alone unless the
    /// caller adds a resolver to them.
    /// </summary>
    public JsonSerializerOptions? JsonOptions { get; init; }

    /// <summary>
    /// Gets the collection of signatures to produce. At least one signature is required; the
    /// <see cref="JoseSerializationFormat.Compact"/> and <see cref="JoseSerializationFormat.Flattened"/> formats
    /// require exactly one. The collection is copied when it is set.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<JoseSignatureParameters> Signatures
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }
}
