// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text.Json;

namespace NCode.Jose.Encoders;

/// <summary>
/// Provides an implementation of <see cref="JoseEncoder"/> that can be used to encrypt JWE tokens.
/// </summary>
/// <param name="joseSerializer">The <see cref="JoseSerializer"/> instance.</param>
/// <param name="encryptionParameters">The JOSE encryption credentials and parameters.</param>
internal class JoseEncryptionEncoder(
    JoseSerializer joseSerializer,
    JoseEncryptionParameters encryptionParameters
) : CommonJoseEncoder(joseSerializer)
{
    private JoseEncryptionParameters EncryptionParameters { get; } = encryptionParameters;

    /// <inheritdoc />
    protected override JsonSerializerOptions? PayloadJsonOptions =>
        EncryptionParameters.JsonOptions;

    /// <inheritdoc />
    public override ValueTask EncodeAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken
    ) => JoseSerializer.EncodeAsync(tokenWriter, payload, EncryptionParameters, cancellationToken);
}
