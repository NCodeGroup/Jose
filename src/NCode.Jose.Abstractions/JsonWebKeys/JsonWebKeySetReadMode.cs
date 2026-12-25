// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// How a JSON Web Key Set is read when one of its keys is malformed or can't be imported.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1715.
[PublicAPI]
public enum JsonWebKeySetReadMode
{
    /// <summary>
    /// A key that is malformed or can't be imported is skipped, so one bad key never hides the rest, as a relying
    /// party reads a set another party publishes.
    /// </summary>
    Lenient,

    /// <summary>
    /// A key that is malformed or can't be imported fails the whole set, as a host reads a set it is given to store.
    /// </summary>
    Strict,
}
