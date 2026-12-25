// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Jose;
using NCode.PropertyBag;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Validation;

/// <summary>
/// Provides the signature for a delegate that returns a collection of <c>SecretKey</c> instances that are to be
/// used to validate a JSON Web Token (JWT).
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public delegate ValueTask<IReadOnlyCollection<SecretKey>> ResolveJwtValidationKeysAsync(
    JoseToken token,
    IPropertyBag propertyBag,
    ISecretKeyCollectionProvider secretKeyCollectionProvider,
    CancellationToken cancellationToken
);
