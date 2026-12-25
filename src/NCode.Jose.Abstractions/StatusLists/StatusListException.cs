// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Represents the error that occurs when a status list or its token could not be read. <see cref="FailureCode"/> names
/// why: a format code, or the code of the token's validation.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
[PublicAPI]
[Serializable]
[Experimental("NCJEXP0002")]
public sealed class StatusListException : JoseException
{
    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListException"/> class.
    /// </summary>
    public StatusListException()
    {
        // nothing
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListException"/> class with the specified error message.
    /// </summary>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    public StatusListException(string message)
        : base(message)
    {
        // nothing
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListException"/> class with the specified error message and
    /// a reference to the inner exception that is the cause of this exception.
    /// </summary>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    /// <param name="inner">The exception that is the cause of the current exception, or a null reference if no inner
    /// exception is specified.</param>
    public StatusListException(string message, Exception inner)
        : base(message, inner)
    {
        // nothing
    }

    /// <summary>
    /// Gets the code that names why the status list could not be read: one of <see cref="StatusListFailureCodes"/>, or
    /// the failure code of the token's validation.
    /// </summary>
    public string FailureCode { get; init; } = StatusListFailureCodes.InvalidStatusList;
}
