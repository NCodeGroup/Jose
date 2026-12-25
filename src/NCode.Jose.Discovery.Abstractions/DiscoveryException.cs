// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// Represents errors that occur while a remote document, such as a <c>JSON Web Key Set (JWK Set)</c>, is fetched or
/// read.
/// </summary>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
[PublicAPI]
[Serializable]
public sealed class DiscoveryException : Exception
{
    /// <summary>
    /// The message of an exception created without one.
    /// </summary>
    private const string DefaultMessage = "The remote document could not be fetched.";

    /// <summary>
    /// Gets the machine-readable code of the reason the fetch failed. The default is
    /// <see cref="DiscoveryFailureCodes.FetchFailed"/>.
    /// </summary>
    public string FailureCode { get; init; } = DiscoveryFailureCodes.FetchFailed;

    /// <summary>
    /// Initializes a new instance of the <see cref="DiscoveryException"/> class with a default error message.
    /// </summary>
    public DiscoveryException()
        : base(DefaultMessage)
    {
        // nothing
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DiscoveryException"/> class with the specified error message.
    /// </summary>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    public DiscoveryException(string message)
        : base(message)
    {
        // nothing
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DiscoveryException"/> class with the specified error message and a
    /// reference to the inner exception that is the cause of this exception.
    /// </summary>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    /// <param name="inner">The exception that is the cause of the current exception, or a null reference if no inner
    /// exception is specified.</param>
    public DiscoveryException(string message, Exception inner)
        : base(message, inner)
    {
        // nothing
    }
}
