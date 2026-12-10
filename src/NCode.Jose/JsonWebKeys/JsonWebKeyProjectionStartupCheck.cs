// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// The options type the startup check of the registered <see cref="IJsonWebKeyProjection"/> instances validates, so the
/// host's options validation runs it when the host starts.
/// </summary>
// See ADR-1592.
internal sealed class JsonWebKeyProjectionStartupCheck;
