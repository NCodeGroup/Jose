// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Cose.Messages;
using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

// See ADR-1744.
public class CoseContentKeysTests
{
    /// <summary>
    /// A local key management algorithm whose unwrap throws the exception given.
    /// </summary>
    private sealed class ThrowingKeyManagementAlgorithm(Exception exception)
        : KeyManagementAlgorithm
    {
        /// <inheritdoc />
        public override string Name => "THROWS";

        /// <inheritdoc />
        public override IReadOnlyList<AlgorithmKeyType> KeyTypes => [];

        /// <inheritdoc />
        public override IReadOnlyCollection<KeySizes> GetLegalCekByteSizes(int kekSizeBits) => [];

        /// <inheritdoc />
        public override int GetEncryptedContentKeySizeBytes(int kekSizeBits, int cekSizeBytes) =>
            throw new NotSupportedException();

        /// <inheritdoc />
        public override void NewKey(
            SecretKey secretKey,
            IDictionary<string, object> header,
            Span<byte> contentKey
        ) => throw new NotSupportedException();

        /// <inheritdoc />
        public override void WrapKey(
            SecretKey secretKey,
            IDictionary<string, object> header,
            ReadOnlySpan<byte> contentKey,
            IBufferWriter<byte> encryptedContentKeyWriter
        ) => throw new NotSupportedException();

        /// <inheritdoc />
        public override void WrapNewKey(
            SecretKey secretKey,
            IDictionary<string, object> header,
            Span<byte> contentKey,
            IBufferWriter<byte> encryptedContentKeyWriter
        ) => throw new NotSupportedException();

        /// <inheritdoc />
        public override bool TryUnwrapKey(
            SecretKey secretKey,
            JsonElement header,
            ReadOnlySpan<byte> encryptedContentKey,
            Span<byte> contentKey,
            out int bytesWritten
        ) => throw exception;
    }

    private static bool TryUnwrap(CoseTestHost host, Exception exception, out int written)
    {
        var key = host.KeyFactory.CreateSymmetric(
            new KeyMetadata(),
            CoseTestKeys.Hex(CoseTestKeys.HmacKey)
        );
        return CoseContentKeys.TryUnwrap(
            new ThrowingKeyManagementAlgorithm(exception),
            key,
            new byte[16],
            new byte[32],
            out written
        );
    }

    #region TryUnwrap

    [Fact]
    public async Task TryUnwrap_AlgorithmThrowsInvalidOperationException_Propagates()
    {
        await using var host = new CoseTestHost();
        var exception = Assert.Throws<InvalidOperationException>(() =>
            TryUnwrap(
                host,
                new InvalidOperationException("The algorithm is in a bad state."),
                out _
            )
        );

        Assert.Equal("The algorithm is in a bad state.", exception.Message);
    }

    [Fact]
    public async Task TryUnwrap_AlgorithmThrowsCryptographicException_ReturnsFalse()
    {
        await using var host = new CoseTestHost();
        var result = TryUnwrap(
            host,
            new CryptographicException("The wrapped key is malformed."),
            out var written
        );

        Assert.False(result);
        Assert.Equal(0, written);
    }

    #endregion
}
