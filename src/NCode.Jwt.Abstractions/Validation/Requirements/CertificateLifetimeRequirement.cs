// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that, when the signing key is a certificate, asserts the certificate is active and non-expired,
/// allowing for the configured <see cref="ClockSkew"/>.
/// </summary>
/// <param name="ClockSkew">The amount of time to allow for clock skew when comparing certificate validity dates. It
/// must not be negative.</param>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public sealed record CertificateLifetimeRequirement(TimeSpan ClockSkew) : IJwtValidationRequirement;
