// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// A status list token resolver that cannot answer: every call returns a faulted task, as an unreachable list does.
/// </summary>
internal sealed class ThrowingStatusListTokenResolver : IStatusListTokenResolver
{
    /// <inheritdoc />
    public ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
        string uri,
        string mediaType,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromException<ReadOnlyMemory<byte>>(
            new HttpRequestException("The status list is unreachable.")
        );
}
