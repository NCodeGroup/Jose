// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text.Json;

namespace NCode.Jose.Encoders;

/// <summary>
/// Provides an implementation of <see cref="JoseEncoder"/> that can be used to sign JWS tokens.
/// </summary>
/// <param name="joseSerializer">The <see cref="JoseSerializer"/> instance.</param>
/// <param name="signingParameters">The JOSE signing credentials and parameters.</param>
internal class JoseSigningEncoder(
    JoseSerializer joseSerializer,
    JoseSigningParameters signingParameters
) : CommonJoseEncoder(joseSerializer)
{
    private JoseSigningParameters SigningParameters { get; } = signingParameters;

    /// <inheritdoc />
    protected override JsonSerializerOptions? PayloadJsonOptions => SigningParameters.JsonOptions;

    /// <inheritdoc />
    // A JWS carries its payload's encoded text, which may be a Nested JWT's plaintext (ADR-1693).
    protected override bool IsTokenSensitive => true;

    /// <inheritdoc />
    public override ValueTask EncodeAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken
    ) => JoseSerializer.EncodeAsync(tokenWriter, payload, SigningParameters, cancellationToken);
}
