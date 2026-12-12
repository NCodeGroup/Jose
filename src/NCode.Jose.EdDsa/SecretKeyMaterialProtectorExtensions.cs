// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;

namespace NCode.Jose.EdDsa;

/// <summary>
/// Protects and unprotects key material through an <see cref="ISecretKeyMaterialProtector"/>: a copy of the members
/// of NCode.Secrets' <c>SecretKeyMaterialProtectorExtensions</c> that this package calls, which the package
/// <c>NCode.Secrets.Abstractions</c> doesn't hold.
/// </summary>
// See ADR-1540 and ADR-1610 decision 1.
// No other package in this repository holds a copy of this class.
internal static class SecretKeyMaterialProtectorExtensions
{
    extension(ISecretKeyMaterialProtector protector)
    {
        /// <summary>
        /// Protects the plaintext and returns its protected form. The protected form is not secret, so it is
        /// array-backed memory.
        /// </summary>
        /// <param name="plaintext">The plaintext to protect.</param>
        /// <returns>The protected form of the plaintext.</returns>
        /// <exception cref="ArgumentNullException">The protector is <c>null</c>.</exception>
        public ReadOnlyMemory<byte> Protect(ReadOnlySpan<byte> plaintext)
        {
            ArgumentNullException.ThrowIfNull(protector);

            var protectedLength = protector.GetProtectedLength(plaintext.Length);
            var writer = BufferFactory.CreateArrayBufferWriter(protectedLength);
            var destination = writer.GetSpan(protectedLength);
            var bytesWritten = protector.Protect(plaintext, destination);
            writer.Advance(bytesWritten);
            return writer.WrittenMemory;
        }

        /// <summary>
        /// Unprotects the protected data and writes its plaintext to the destination writer.
        /// </summary>
        /// <param name="protectedData">The protected data to unprotect.</param>
        /// <param name="destination">The writer that receives the plaintext.</param>
        /// <typeparam name="TWriter">The type of the writer.</typeparam>
        /// <exception cref="ArgumentNullException">The protector is <c>null</c>.</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The protected data does not
        /// authenticate.</exception>
        public void Unprotect<TWriter>(ReadOnlySpan<byte> protectedData, ref TWriter destination)
            where TWriter : IBufferWriter<byte>, allows ref struct
        {
            ArgumentNullException.ThrowIfNull(protector);

            var plaintextLength = protector.GetPlaintextLength(protectedData.Length);
            var span = destination.GetSpan(plaintextLength);
            var bytesWritten = protector.Unprotect(protectedData, span);
            destination.Advance(bytesWritten);
        }
    }
}
