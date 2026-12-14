// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.DPoP;

/// <summary>
/// Refuses a negative DPoP proof lifetime, which would refuse every proof, as the caller's error before a proof is
/// read.
/// </summary>
// See ADR-1659 decision 4.
internal static class DPoPProofLifetime
{
    /// <summary>
    /// The message of the exception thrown for a negative DPoP proof lifetime.
    /// </summary>
    private const string NegativeLifetimeMessage = "The DPoP proof lifetime must not be negative.";

    /// <summary>
    /// Throws when the <see cref="DPoPProofValidationParameters.Lifetime"/> of the proof validation parameters is
    /// negative.
    /// </summary>
    /// <param name="parameters">The proof validation parameters whose lifetime is checked.</param>
    /// <param name="paramName">The name of the caller's parameter that carries <paramref name="parameters"/>, which
    /// the exception names.</param>
    /// <exception cref="ArgumentException">The lifetime is negative.</exception>
    public static void ThrowIfNegative(DPoPProofValidationParameters parameters, string paramName)
    {
        if (parameters.Lifetime < TimeSpan.Zero)
            throw new ArgumentException(NegativeLifetimeMessage, paramName);
    }
}
