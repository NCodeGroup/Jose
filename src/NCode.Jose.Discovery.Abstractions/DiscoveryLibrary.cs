// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Registration;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides a type discriminator for <c>IServiceBuilder&lt;T&gt;</c>.
/// </summary>
[PublicAPI]
public readonly struct DiscoveryLibrary : IRegistrationMarker<DiscoveryLibrary>;
