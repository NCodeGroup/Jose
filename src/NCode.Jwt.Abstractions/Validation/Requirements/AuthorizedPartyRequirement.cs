// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts the <c>azp</c> (authorized party) claim, when the token carries one, is
/// <see cref="AuthorizedParty"/> (OpenID Connect Core 1.0 §3.1.3.7). A token without <c>azp</c> satisfies it; an
/// <c>azp</c> of another value fails with <see cref="JwtValidationFailureCodes.InvalidAuthorizedParty"/>, and one that
/// isn't a JSON string with <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
/// </summary>
/// <param name="AuthorizedParty">The client identifier the <c>azp</c> claim must hold.</param>
// See ADR-1641 decision 3, ADR-1643 decision 5 and ADR-1644.
[PublicAPI]
public sealed record AuthorizedPartyRequirement(string AuthorizedParty) : IJwtValidationRequirement;
