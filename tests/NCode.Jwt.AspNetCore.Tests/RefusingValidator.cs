// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;
using NCode.PropertyBag;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// A JWT validator that refuses every token with the exception it holds.
/// </summary>
/// <param name="exception">The exception of each failed result.</param>
internal sealed class RefusingValidator(Exception exception) : IJwtValidator
{
    /// <inheritdoc />
    public ValueTask<JwtValidationResult> ValidateAsync(
        string token,
        JwtValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var propertyBag = parameters.PropertyBag.CreateChild();
        var result = JwtValidationResult.Fail(parameters, propertyBag, token, exception);
        return ValueTask.FromResult(result);
    }
}
