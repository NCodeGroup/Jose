// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// An algorithm, or a family of COSE algorithms, that the packages leave out.
/// </summary>
/// <param name="Identifier">The identifier cell's text.</param>
/// <param name="Specification">The specification, cited as
/// <see cref="AlgorithmSpecifications"/> cites one.</param>
/// <param name="Why">Why the packages leave it out.</param>
/// <param name="JoseType">The type of a JOSE algorithm.</param>
/// <param name="JoseCode">The identifier of a JOSE algorithm, or <c>null</c> for COSE
/// algorithms.</param>
/// <param name="CoseIdentifiers">The identifiers of the COSE algorithms.</param>
internal sealed record NotSupportedAlgorithm(
    string Identifier,
    string Specification,
    string Why,
    AlgorithmType JoseType,
    string? JoseCode,
    int[] CoseIdentifiers
);
