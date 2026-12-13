// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;

namespace NCode.Jose.DPoP.Http.Tests;

/// <summary>
/// Holds a body whose length the content doesn't state, as the body of a streamed response doesn't.
/// </summary>
/// <param name="body">The bytes of the body.</param>
public sealed class UnsizedContent(byte[] body) : HttpContent
{
    /// <summary>
    /// Gets the bytes of the body.
    /// </summary>
    private byte[] Body { get; } = body;

    /// <inheritdoc />
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        stream.WriteAsync(Body).AsTask();

    /// <inheritdoc />
    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }
}
