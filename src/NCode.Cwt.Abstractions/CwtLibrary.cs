// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Registration;

namespace NCode.Cwt;

/// <summary>
/// Provides a type discriminator for <c>IServiceBuilder&lt;T&gt;</c>.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
[PublicAPI]
public readonly struct CwtLibrary : IRegistrationMarker<CwtLibrary>;
