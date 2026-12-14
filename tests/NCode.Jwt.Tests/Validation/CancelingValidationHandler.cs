// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// A validation handler that throws an <see cref="OperationCanceledException"/>, as a handler that observes the
/// caller's token does once that token is canceled.
/// </summary>
internal sealed class CancelingValidationHandler : IJwtValidationHandler
{
    /// <summary>
    /// Throws an <see cref="OperationCanceledException"/> for the caller's token.
    /// </summary>
    /// <param name="context">The validation context.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>A faulted task.</returns>
    public ValueTask HandleAsync(
        JwtValidationContext context,
        CancellationToken cancellationToken
    ) => ValueTask.FromException(new OperationCanceledException(cancellationToken));
}
