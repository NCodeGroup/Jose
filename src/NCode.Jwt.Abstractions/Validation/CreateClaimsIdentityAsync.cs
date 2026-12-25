// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using JetBrains.Annotations;
using NCode.PropertyBag;

namespace NCode.Jwt.Validation;

/// <summary>
/// Provides the signature for a delegate that creates a <see cref="ClaimsIdentity"/> instance from a decoded JSON Web
/// Token (JWT).
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public delegate ValueTask<ClaimsIdentity> CreateClaimsIdentityAsync(
    DecodedJwt decodedJwt,
    IPropertyBag propertyBag,
    string authenticationType,
    string nameClaimType,
    string roleClaimType,
    CancellationToken cancellationToken
);
