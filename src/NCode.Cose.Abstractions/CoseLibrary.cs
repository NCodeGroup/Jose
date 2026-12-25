// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Registration;

namespace NCode.Cose;

/// <summary>
/// Provides a type discriminator for <c>IServiceBuilder&lt;T&gt;</c>.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
[PublicAPI]
public readonly struct CoseLibrary : IRegistrationMarker<CoseLibrary>;
