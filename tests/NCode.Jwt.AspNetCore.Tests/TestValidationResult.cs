// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP;
using NCode.Jwt.Validation;
using NCode.PropertyBag;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// Makes the validation results that the tests of the events and of their contexts hand to them.
/// </summary>
internal static class TestValidationResult
{
    /// <summary>
    /// Creates the result of a token that the validator refused, which every context of the package accepts.
    /// </summary>
    /// <returns>The failed validation result.</returns>
    public static JwtValidationResult CreateRefused()
    {
        var parameters = new JwtValidationParameters();
        var propertyBag = parameters.PropertyBag.CreateChild();
        var exception = new InvalidOperationException("The token is refused.");
        return JwtValidationResult.Fail(parameters, propertyBag, "a.b.c", exception);
    }

    /// <summary>
    /// Creates the result of a proof that the request validator refused, which every context of the DPoP scheme
    /// accepts.
    /// </summary>
    /// <returns>The failed proof validation result.</returns>
    public static DPoPRequestValidationResult CreateRefusedProof() =>
        DPoPRequestValidationResult.Fail(
            DPoPValidationFailureCodes.InvalidProof,
            "The proof is refused.",
            null
        );
}
