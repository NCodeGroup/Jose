// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using Moq;
using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests;

// See ADR-1733.
public class CoseSerializerDefaultMembersTests : IDisposable
{
    /// <summary>
    /// Gets the repository of the mocks, which each test verifies when it is disposed.
    /// </summary>
    private MockRepository Mocks { get; } = new(MockBehavior.Strict);

    /// <inheritdoc />
    public void Dispose()
    {
        Mocks.Verify();
    }

    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    private static (byte[] Encoded, CoseDecryptionParameters Parameters) Encrypt0(CoseTestHost host)
    {
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "our-secret");
        var encoded = host.Serializer.EncodeEncrypt0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.A128Gcm),
            new CoseEncodingParameters()
        );
        var parameters = new CoseDecryptionParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            Keys = [key],
        };
        return (encoded, parameters);
    }

    #region DecryptAsync Tests

    [Fact]
    public async Task DecryptAsync_Default_CallsDecrypt()
    {
        await using var host = new CoseTestHost();
        var (encoded, parameters) = Encrypt0(host);
        var serializer = Mocks.Create<ICoseSerializer>(MockBehavior.Loose);
        serializer.CallBase = true;
        serializer
            .Setup(x => x.Decrypt(It.IsAny<ReadOnlyMemory<byte>>(), parameters))
            .Returns(
                (ReadOnlyMemory<byte> message, CoseDecryptionParameters p) =>
                    host.Serializer.Decrypt(message, p)
            )
            .Verifiable();

        var decrypted = await serializer.Object.DecryptAsync(
            encoded,
            parameters,
            CancellationToken.None
        );

        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task DecryptAsync_DefaultWriterOverload_CallsDecrypt()
    {
        await using var host = new CoseTestHost();
        var (encoded, parameters) = Encrypt0(host);
        var serializer = Mocks.Create<ICoseSerializer>(MockBehavior.Loose);
        serializer.CallBase = true;
        serializer
            .Setup(x =>
                x.Decrypt(
                    It.IsAny<ReadOnlyMemory<byte>>(),
                    parameters,
                    ref It.Ref<IBufferWriter<byte>>.IsAny
                )
            )
            .Returns(
                new DecryptWithWriter(
                    (
                        ReadOnlyMemory<byte> message,
                        CoseDecryptionParameters p,
                        ref IBufferWriter<byte> w
                    ) => host.Serializer.Decrypt(message, p, ref w)
                )
            )
            .Verifiable();
        using var plaintext = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);

        var decrypted = await serializer.Object.DecryptAsync(
            encoded,
            parameters,
            plaintext,
            CancellationToken.None
        );

        Assert.Equal(Content, plaintext.WrittenSpan.ToArray());
        Assert.Equal(CoseMessageType.Encrypt0, decrypted.MessageType);
    }

    #endregion

    private delegate CoseDecryptedMessage DecryptWithWriter(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        ref IBufferWriter<byte> plaintext
    );
}
