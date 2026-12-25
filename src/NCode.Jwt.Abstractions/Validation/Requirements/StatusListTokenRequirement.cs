// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that checks the <c>status_list</c> claim of a JSON Web Token (JWT) status list token
/// (draft-ietf-oauth-status-list-21 §5.1): when the claim is an object, its <c>bits</c> member is 1, 2, 4 or 8 and its
/// <c>lst</c> member is a base64url string, and a <c>ttl</c> claim, when present, is a positive whole number.
/// <c>ValidateStatusListToken</c> adds it, and a status list token reader requires it, as the mark that the profile
/// was applied.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1650 and ADR-1651 decision 3.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed record StatusListTokenRequirement : IJwtValidationRequirement;
