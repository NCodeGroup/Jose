// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that binds the token's <c>iss</c> claim to the <c>x5c</c> end-entity certificate whose key verified
/// it. The key resolution must have recorded the certificate's <see cref="X509ChainIssuer"/> in the validation's
/// property bag, else the token fails with <see cref="JwtValidationFailureCodes.InvalidCertificate"/>, and an
/// <c>iss</c>, when present, must be a string that equals one of its <see cref="X509ChainIssuer.UriNames"/> ordinally,
/// else the token fails with <see cref="JwtValidationFailureCodes.InvalidIssuer"/>. A token without <c>iss</c> passes.
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
// See ADR-1652 decision 4 and ADR-1664.
[PublicAPI]
public sealed record X509ChainIssuerRequirement : IJwtValidationRequirement;
