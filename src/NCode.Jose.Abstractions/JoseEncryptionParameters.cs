// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;

namespace NCode.Jose;

/// <summary>
/// Contains the parameters that are required when encoding a JWE token, for any serialization format. The
/// content-encryption (<c>enc</c>) and compression (<c>zip</c>) algorithms are shared by all recipients and are
/// specified here; each recipient wraps the shared content-encryption key (CEK) with its own key-management algorithm.
/// The compact serialization is the degenerate case of exactly one recipient with no shared unprotected header and no
/// additional authenticated data (AAD); the flattened and general JSON serializations additionally support those, and
/// the general JSON serialization supports multiple recipients.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1686.
[PublicAPI]
public sealed class JoseEncryptionParameters
{
    /// <summary>
    /// Initializes a new instance of the <see cref="JoseEncryptionParameters"/> class. The <see cref="Recipients"/>
    /// property must be set via an object initializer.
    /// </summary>
    /// <param name="encryptionAlgorithm">The shared content-encryption (<c>enc</c>) algorithm.</param>
    public JoseEncryptionParameters(AuthenticatedEncryptionAlgorithm encryptionAlgorithm)
    {
        EncryptionAlgorithm = encryptionAlgorithm;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JoseEncryptionParameters"/> class with a single recipient using the
    /// specified aggregate credentials and default parameters.
    /// </summary>
    /// <param name="encryptionCredentials">The aggregate credentials (KEK, key-management algorithm, content-encryption
    /// algorithm, and optional compression algorithm) used to encrypt to a single recipient.</param>
    [SetsRequiredMembers]
    public JoseEncryptionParameters(JoseEncryptionCredentials encryptionCredentials)
    {
        EncryptionAlgorithm = encryptionCredentials.AuthenticatedEncryptionAlgorithm;
        CompressionAlgorithm = encryptionCredentials.CompressionAlgorithm;
        var credentials = new JoseKeyManagementCredentials(
            encryptionCredentials.SecretKey,
            encryptionCredentials.KeyManagementAlgorithm
        );
        Recipients = [new JoseRecipientParameters(credentials)];
    }

    /// <summary>
    /// Gets the serialization format to produce. The default value is <see cref="JoseSerializationFormat.Compact"/>.
    /// The <see cref="JoseSerializationFormat.Compact"/> and <see cref="JoseSerializationFormat.Flattened"/> formats
    /// require exactly one recipient.
    /// </summary>
    public JoseSerializationFormat Format { get; init; } = JoseSerializationFormat.Compact;

    /// <summary>
    /// Gets the shared <see cref="AuthenticatedEncryptionAlgorithm"/> (<c>enc</c>) used to encrypt the payload once for
    /// all recipients.
    /// </summary>
    public AuthenticatedEncryptionAlgorithm EncryptionAlgorithm { get; }

    /// <summary>
    /// Gets the optional shared <see cref="CompressionAlgorithm"/> (<c>zip</c>) applied to the payload before
    /// encryption. The default value is <c>null</c> (no compression). The serializer writes <c>zip</c> from this
    /// algorithm alone, and refuses to encode a JWE whose headers, as the caller gives them, name <c>zip</c>.
    /// </summary>
    public CompressionAlgorithm? CompressionAlgorithm { get; init; }

    /// <summary>
    /// Gets the value for the <c>typ</c> JOSE header parameter that is emitted into the shared protected header. The
    /// default value is <c>JWT</c>. Use <c>null</c> or an empty string to omit the header.
    /// </summary>
    public string? TokenType { get; init; } = JoseTokenTypes.Jwt;

    /// <summary>
    /// Gets any additional members to include in the shared JOSE Protected Header (the integrity-protected header
    /// shared by all recipients). For the compact serialization, the single recipient's key-management headers are
    /// folded into this header. The default value is <c>null</c>. The collection is copied when it is set. No member
    /// may be named <c>zip</c>, which the serializer writes from <see cref="CompressionAlgorithm"/> alone.
    /// </summary>
    public IReadOnlyDictionary<string, object>? ProtectedHeaders
    {
        get;
        init => field = HeaderDictionaries.CopyInOrder(value);
    }

    /// <summary>
    /// Gets any additional members to include in the shared JWE Shared Unprotected Header (the <c>unprotected</c>
    /// member shared by all recipients but not integrity protected). This is only valid for the JSON serialization. The
    /// default value is <c>null</c>. The collection is copied when it is set. No member may be named <c>zip</c>, which
    /// may occur only in the protected header.
    /// </summary>
    public IReadOnlyDictionary<string, object>? SharedUnprotectedHeaders
    {
        get;
        init => field = HeaderDictionaries.CopyInOrder(value);
    }

    /// <summary>
    /// Gets the optional additional authenticated data (AAD) that is integrity protected but not encrypted. This is
    /// only valid for the JSON serialization. The default value is <c>null</c>.
    /// </summary>
    public ReadOnlyMemory<byte>? AdditionalAuthenticatedData { get; init; }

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
    /// Gets the collection of recipients to produce. At least one recipient is required; the
    /// <see cref="JoseSerializationFormat.Compact"/> and <see cref="JoseSerializationFormat.Flattened"/> formats
    /// require exactly one. Direct key-management algorithms (<c>dir</c> and <c>ECDH-ES</c>) may only be used with a
    /// single recipient. The collection is copied when it is set.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<JoseRecipientParameters> Recipients
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }
}
