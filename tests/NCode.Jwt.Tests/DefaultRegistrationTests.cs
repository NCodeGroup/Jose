// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests;

/// <summary>
/// Tests <see cref="DefaultRegistration"/>.
/// </summary>
// See ADR-1642 decision 3.
public sealed class DefaultRegistrationTests
{
    #region AddJwtLibrary Tests

    /// <summary>
    /// Verifies that the JWT library registers the handler of each requirement the token profiles add.
    /// </summary>
    /// <param name="handlerType">The handler type that must be registered.</param>
    [Theory]
    [InlineData(typeof(TrustedAudienceRequirementHandler))]
    [InlineData(typeof(AuthorizedPartyRequirementHandler))]
    [InlineData(typeof(AuthenticationTimeRequirementHandler))]
    [InlineData(typeof(TokenHashRequirementHandler))]
    [InlineData(typeof(StatusListTokenRequirementHandler))]
    [InlineData(typeof(TokenStatusRequirementHandler))]
    [InlineData(typeof(ProhibitedClaimRequirementHandler))]
    [InlineData(typeof(AnyRequiredClaimRequirementHandler))]
    [InlineData(typeof(SecurityEventsRequirementHandler))]
    [InlineData(typeof(X509ChainIssuerRequirementHandler))]
    public async Task AddJwtLibrary_WhenCalled_RegistersTheHandler(Type handlerType)
    {
        await using var provider = ValidationContexts.CreateProvider();

        var handlers = provider.GetServices<IJwtValidationHandler>();

        Assert.Contains(handlers, handler => handler.GetType() == handlerType);
    }

    #endregion
}
