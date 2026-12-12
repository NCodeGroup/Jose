// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Keys;

namespace NCode.Jose;

/// <summary>
/// Checks a <see cref="SecretKey"/>'s type and size: a copy of NCode.Secrets' <c>SecretKeyExtensions</c>, which the
/// package <c>NCode.Secrets.Abstractions</c> doesn't hold.
/// </summary>
// See ADR-1610 decision 1.
// The other copy of this class is in the package NCode.Jose.EdDsa.
// A change to one copy is made to both.
internal static class SecretKeyExtensions
{
    extension(SecretKey secretKey)
    {
        /// <summary>
        /// Validates that the <see cref="SecretKey"/> is of the expected type and of a legal size.
        /// </summary>
        /// <param name="legalKeyBitSizes">The legal key sizes, in bits.</param>
        /// <typeparam name="T">The expected type of the secret key.</typeparam>
        /// <returns>The secret key as the expected type.</returns>
        /// <exception cref="ArgumentNullException">The secret key is <c>null</c>.</exception>
        /// <exception cref="ArgumentException">The key is not a <typeparamref name="T"/>, or its size is not
        /// legal.</exception>
        public T Validate<T>(IEnumerable<KeySizes> legalKeyBitSizes)
            where T : SecretKey
        {
            ArgumentNullException.ThrowIfNull(secretKey);

            // CA2208 does not treat a C# 14 extension-block receiver as a parameter, but
            // `secretKey` is precisely the argument being validated, so naming it is correct.
#pragma warning disable CA2208
            if (secretKey is not T typedSecretKey)
            {
                var secretKeyType = secretKey.GetType();
                throw new ArgumentException(
                    $"The secret key was expected to be a type of '{typeof(T).FullName}', but '{secretKeyType.FullName}' was given instead.",
                    nameof(secretKey)
                );
            }

            if (!KeySizesUtility.IsLegalSize(legalKeyBitSizes, secretKey.KeySizeBits))
            {
                throw new ArgumentException(
                    "The secret key does not have a valid size for this cryptographic algorithm.",
                    nameof(secretKey)
                );
            }
#pragma warning restore CA2208

            return typedSecretKey;
        }
    }
}
