// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jwk;
using NCode.Secrets.Keys;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Represents the outcome of importing a JSON Web Key as a public key: the key and its JSON Web Key when the import
/// succeeds, or the code and reason of the check that failed.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1715.
[PublicAPI]
public sealed class JsonWebKeyImportResult
{
    /// <summary>
    /// Creates the result of a key that was imported.
    /// </summary>
    /// <param name="secretKey">The imported public key.</param>
    /// <param name="jsonWebKey">The JSON Web Key the key was imported from, typed by its key type's rules.</param>
    /// <returns>A valid result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secretKey"/> or <paramref name="jsonWebKey"/> is
    /// <see langword="null"/>.</exception>
    public static JsonWebKeyImportResult Success(SecretKey secretKey, JsonWebKey jsonWebKey)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        ArgumentNullException.ThrowIfNull(jsonWebKey);
        return new JsonWebKeyImportResult { SecretKey = secretKey, JsonWebKey = jsonWebKey };
    }

    /// <summary>
    /// Creates the result of a key that was not imported.
    /// </summary>
    /// <param name="failureCode">The code of the failure, one of <see cref="JsonWebKeyImportFailureCodes"/>.</param>
    /// <param name="failureReason">The reason of the failure.</param>
    /// <param name="exception">The exception that failed the import, or <see langword="null"/> when a check
    /// failed.</param>
    /// <returns>An invalid result.</returns>
    /// <exception cref="ArgumentException"><paramref name="failureCode"/> or <paramref name="failureReason"/> is null
    /// or empty.</exception>
    public static JsonWebKeyImportResult Fail(
        string failureCode,
        string failureReason,
        Exception? exception = null
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(failureCode);
        ArgumentException.ThrowIfNullOrEmpty(failureReason);
        return new JsonWebKeyImportResult
        {
            FailureCode = failureCode,
            FailureReason = failureReason,
            Exception = exception,
        };
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JsonWebKeyImportResult"/> class.
    /// </summary>
    private JsonWebKeyImportResult() { }

    /// <summary>
    /// Gets the imported public key, or <see langword="null"/> when the import failed.
    /// </summary>
    public SecretKey? SecretKey { get; private init; }

    /// <summary>
    /// Gets the JSON Web Key the key was imported from, or <see langword="null"/> when the import failed.
    /// </summary>
    public JsonWebKey? JsonWebKey { get; private init; }

    /// <summary>
    /// Gets the code of the failure, one of <see cref="JsonWebKeyImportFailureCodes"/>, or <see langword="null"/> when
    /// the import succeeded.
    /// </summary>
    public string? FailureCode { get; private init; }

    /// <summary>
    /// Gets the reason of the failure, or <see langword="null"/> when the import succeeded.
    /// </summary>
    public string? FailureReason { get; private init; }

    /// <summary>
    /// Gets the exception that failed the import, or <see langword="null"/> when the import succeeded or a check
    /// failed.
    /// </summary>
    public Exception? Exception { get; private init; }

    /// <summary>
    /// Gets a value indicating whether the key was imported. When <see langword="true"/>, <see cref="SecretKey"/> and
    /// <see cref="JsonWebKey"/> are not <see langword="null"/>; when <see langword="false"/>,
    /// <see cref="FailureCode"/> and <see cref="FailureReason"/> are not <see langword="null"/>.
    /// </summary>
    [MemberNotNullWhen(true, nameof(SecretKey), nameof(JsonWebKey))]
    [MemberNotNullWhen(false, nameof(FailureCode), nameof(FailureReason))]
    public bool IsValid => FailureCode is null;
}
