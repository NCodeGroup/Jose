// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.KeyManagement;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.Algorithms.KeyManagement;

internal sealed class DummyCommonKeyManagementAlgorithm(KeyManagementAlgorithm inner)
    : CommonKeyManagementAlgorithm
{
    private KeyManagementAlgorithm Inner { get; } = inner;

    public override string Name => Inner.Name;

    public override IReadOnlyList<AlgorithmKeyType> KeyTypes => Inner.KeyTypes;

    public override IReadOnlyCollection<KeySizes> GetLegalCekByteSizes(int kekSizeBits) =>
        Inner.GetLegalCekByteSizes(kekSizeBits);

    public override int GetEncryptedContentKeySizeBytes(int kekSizeBits, int cekSizeBytes) =>
        Inner.GetEncryptedContentKeySizeBytes(kekSizeBits, cekSizeBytes);

    public override void WrapKey(
        SecretKey secretKey,
        IDictionary<string, object> header,
        ReadOnlySpan<byte> contentKey,
        IBufferWriter<byte> encryptedContentKeyWriter
    ) => Inner.WrapKey(secretKey, header, contentKey, encryptedContentKeyWriter);

    public override bool TryUnwrapKey(
        SecretKey secretKey,
        JsonElement header,
        ReadOnlySpan<byte> encryptedContentKey,
        Span<byte> contentKey,
        out int bytesWritten
    ) => Inner.TryUnwrapKey(secretKey, header, encryptedContentKey, contentKey, out bytesWritten);
}
