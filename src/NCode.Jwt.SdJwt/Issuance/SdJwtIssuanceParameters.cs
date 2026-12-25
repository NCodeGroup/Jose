// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwk;
using NCode.Jwt.SdJwt.Digests;
using NCode.Jwt.SdJwt.Profiles;

namespace NCode.Jwt.SdJwt.Issuance;

/// <summary>
/// The inputs of issuing a Selective Disclosure JWT (RFC 9901 §5): the claims, which of them the holder may disclose
/// selectively, and the key the issuer signs with.
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
// See ADR-1686.
[PublicAPI]
public sealed class SdJwtIssuanceParameters
{
    /// <summary>
    /// Gets the asymmetric key and signature algorithm that sign the issuer-signed JWT.
    /// </summary>
    public required JoseSigningCredentials SigningCredentials { get; init; }

    /// <summary>
    /// Gets the claims of the credential, a JSON object. No member at any depth is named <c>_sd</c>, <c>...</c> or
    /// <c>_sd_alg</c>, and no top-level member is named <c>cnf</c> when <see cref="HolderKey"/> is set.
    /// </summary>
    public required JsonElement Claims { get; init; }

    /// <summary>
    /// Gets the JSON Pointers (RFC 6901) of the claims that the holder may disclose selectively: an object member such
    /// as <c>/given_name</c> or <c>/address/street_address</c>, or an array element such as <c>/nationalities/1</c>.
    /// Every pointer names an existing member or element. A pointer within another disclosable claim makes the inner
    /// claim disclosable on its own, so its digest travels in the outer disclosure's value, as RFC 9901 §5.2.4
    /// describes. No pointer names <c>iss</c>, <c>nbf</c>, <c>exp</c> or <c>cnf</c>, a claim the <see cref="Profile"/>
    /// protects, or anything beneath one, because the verifier judges those claims on the issuer-signed payload before
    /// it resolves a disclosure. The default value is empty. The collection is copied when it is set.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<string> DisclosablePaths
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the number of decoy digests (RFC 9901 §4.2.5) added to each <c>_sd</c> array and to each array that has a
    /// disclosable element, so a verifier cannot count the claims the holder withheld. The default value is zero.
    /// </summary>
    public int DecoyDigestCount { get; init; }

    /// <summary>
    /// Gets the name of the registered hash algorithm that computes the digests, written to the <c>_sd_alg</c> claim.
    /// The default value is <see cref="SdJwtDigestAlgorithms.DefaultName"/>.
    /// </summary>
    public string DigestAlgorithm { get; init; } = SdJwtDigestAlgorithms.DefaultName;

    /// <summary>
    /// Gets the public key of the holder, written to the <c>cnf</c> claim as a JSON Web Key so a presentation can be
    /// bound to it with a Key Binding JWT (RFC 9901 §4.3), or <c>null</c> for a credential without key binding. The key
    /// is of a registered asymmetric key type and carries no private member, by that type's own JWK rules.
    /// </summary>
    public JsonWebKey? HolderKey { get; init; }

    /// <summary>
    /// Gets the credential's reference to its status in a Token Status List, written to the issuer-signed payload as
    /// the <c>status_list</c> member of the <c>status</c> claim (draft-ietf-oauth-status-list-21 §6.2), or <c>null</c>
    /// for a credential without one. With it set, <see cref="Claims"/> holds no top-level <c>status</c> member and no
    /// pointer of <see cref="DisclosablePaths"/> names <c>status</c> or anything beneath it, so the verifier reads the
    /// status from the issuer-signed payload.
    /// </summary>
    [Experimental("NCJEXP0002")]
    public StatusListReference? StatusListReference { get; init; }

    /// <summary>
    /// Gets the profile that types the issuer-signed JWT and names the claims it requires and the claims that are never
    /// disclosable, such as <see cref="SdJwtProfiles.SdJwtVc"/>, or <c>null</c> for a plain SD-JWT, whose <c>typ</c> is
    /// <c>JWT</c>.
    /// </summary>
    public SdJwtProfile? Profile { get; init; }

    /// <summary>
    /// Gets a value indicating whether the issuer-signed JWT carries the <c>x5c</c> header parameter: the signing key's
    /// certificate, then those of its issuers, each as base64 DER (RFC 7515 §4.1.6), so a verifier finds the key from
    /// the chain and a trust anchor it names. The signing key must carry its certificate. The default value is
    /// <c>false</c>.
    /// </summary>
    // See ADR-1652 decision 3 and ADR-1681.
    public bool IncludeCertificateChain { get; init; }
}
