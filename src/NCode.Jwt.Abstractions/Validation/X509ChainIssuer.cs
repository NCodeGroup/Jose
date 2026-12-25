// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.PropertyBag;

namespace NCode.Jwt.Validation;

/// <summary>
/// The names of the <c>x5c</c> end-entity certificate whose key verifies a token: its subject and its URI Subject
/// Alternative Names. A key resolution that takes the key from <c>x5c</c> records it in the validation's property bag
/// under <see cref="PropertyKey"/>, and <see cref="X509ChainIssuerRequirement"/> binds the token's <c>iss</c> claim to
/// it.
/// </summary>
/// <param name="Subject">The subject of the end-entity certificate.</param>
/// <param name="UriNames">The URI Subject Alternative Names of the end-entity certificate, in order.</param>
/// <seealso href="/guides/sd-jwt/"/>
// See ADR-1652 decision 4 and ADR-1664.
[PublicAPI]
public sealed record X509ChainIssuer(string Subject, ImmutableArray<string> UriNames)
{
    /// <summary>
    /// Gets the key under which a key resolution records the issuer in the property bag of a validation.
    /// </summary>
    public static PropertyBagKey<X509ChainIssuer> PropertyKey { get; } =
        new("NCode.Jwt.Validation.X509ChainIssuer");
}
