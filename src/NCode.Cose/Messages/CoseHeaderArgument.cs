// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Messages;

/// <summary>
/// Holds the header parameters a caller supplies for one layer of a message to encode, with the name of the public
/// method's argument that carries them, which each exception about them reports as its parameter name.
/// </summary>
/// <param name="ProtectedHeaders">The protected header parameters the caller supplies.</param>
/// <param name="UnprotectedHeaders">The unprotected header parameters the caller supplies.</param>
/// <param name="ParameterName">The name of the public method's argument that carries the header parameters.</param>
internal readonly record struct CoseHeaderArgument(
    IReadOnlyDictionary<CoseLabel, CoseValue> ProtectedHeaders,
    IReadOnlyDictionary<CoseLabel, CoseValue> UnprotectedHeaders,
    string ParameterName
);
