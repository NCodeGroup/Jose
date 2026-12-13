// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.DPoP.Http.Tests;

/// <summary>
/// Holds what one request carried when it reached the inner handler.
/// </summary>
/// <param name="Proofs">The values of the <c>DPoP</c> header, empty when the request had none.</param>
/// <param name="Authorization">The <c>Authorization</c> header, or <see langword="null"/> when the request had none.</param>
/// <param name="Body">The body of the request when held in a byte array, else <see langword="null"/>.</param>
public sealed record SentRequest(IReadOnlyList<string> Proofs, string? Authorization, string? Body);
