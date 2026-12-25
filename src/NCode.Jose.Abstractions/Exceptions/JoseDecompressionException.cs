// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose;

/// <summary>
/// Represents the error that occurs when the decrypted payload of a JWE cannot be decompressed: it is not valid data
/// for its compression algorithm, or it decompresses to more bytes than the configured limit allows.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
[Serializable]
public sealed class JoseDecompressionException : JoseEncryptionException
{
    /// <summary>
    /// Initializes a new instance of the <see cref="JoseDecompressionException"/> class.
    /// </summary>
    public JoseDecompressionException()
    {
        // nothing
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JoseDecompressionException"/> class with the specified error
    /// message.
    /// </summary>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    public JoseDecompressionException(string message)
        : base(message)
    {
        // nothing
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JoseDecompressionException"/> class with the specified error
    /// message and a reference to the inner exception that is the cause of this exception.
    /// </summary>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    /// <param name="inner">The exception that is the cause of the current exception, or a null reference if no inner
    /// exception is specified.</param>
    public JoseDecompressionException(string message, Exception inner)
        : base(message, inner)
    {
        // nothing
    }
}
