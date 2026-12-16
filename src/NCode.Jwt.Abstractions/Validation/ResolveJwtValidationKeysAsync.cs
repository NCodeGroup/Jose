// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Jose;
using NCode.PropertyBag;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Validation;

/// <summary>
/// Provides the signature for a delegate that returns a collection of <see cref="SecretKey"/> instances that are to be
/// used to validate a JSON Web Token (JWT).
/// </summary>
[PublicAPI]
public delegate ValueTask<IReadOnlyCollection<SecretKey>> ResolveJwtValidationKeysAsync(
    JoseToken token,
    IPropertyBag propertyBag,
    ISecretKeyCollectionProvider secretKeyCollectionProvider,
    CancellationToken cancellationToken
);
