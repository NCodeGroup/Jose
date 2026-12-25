// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Registration;

namespace NCode.Jwt;

/// <summary>
/// Provides a type discriminator for <c>IServiceBuilder&lt;T&gt;</c>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public readonly struct JwtLibrary : IRegistrationMarker<JwtLibrary>;
