// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.PropertyBag;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// The names of the certificate whose key verified an issuer-signed JWT under the <c>x5c</c> mechanism: its subject and
/// its URI Subject Alternative Names. The resolver records it in the validation's property bag, and the verifier binds
/// the credential's <c>iss</c> claim to it.
/// </summary>
/// <param name="Subject">The subject of the end-entity certificate.</param>
/// <param name="UriNames">The URI Subject Alternative Names of the end-entity certificate, in order.</param>
// See ADR-1652 decision 4.
internal sealed record X509ChainIssuer(string Subject, ImmutableArray<string> UriNames)
{
    /// <summary>
    /// Gets the key under which the resolver records the issuer in the property bag of a validation.
    /// </summary>
    public static PropertyBagKey<X509ChainIssuer> PropertyKey { get; } =
        new("NCode.Jwt.SdJwt.X509ChainIssuer");
}
