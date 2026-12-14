// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets;
using NCode.Secrets.Keys;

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

    /// <summary>
    /// Verifies that the JWT library registers the <c>x5c</c> key resolver, so no other package is needed for it.
    /// </summary>
    // See ADR-1677 decision 3.
    [Fact]
    public async Task AddJwtLibrary_WhenCalled_RegistersTheX509ChainKeyResolver()
    {
        await using var provider = ValidationContexts.CreateProvider();

        var resolver = provider.GetRequiredService<IX509ChainKeyResolver>();

        Assert.IsType<DefaultX509ChainKeyResolver>(resolver);
    }

    /// <summary>
    /// Verifies that a resolver the host registers before the JWT library takes the built-in one's place.
    /// </summary>
    // See ADR-1677 decision 3.
    [Fact]
    public async Task AddJwtLibrary_WithAResolverRegisteredFirst_KeepsIt()
    {
        var resolver = new StubX509ChainKeyResolver();
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSingleton<IX509ChainKeyResolver>(resolver);
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = serviceCollection.BuildServiceProvider();

        var resolved = provider.GetRequiredService<IX509ChainKeyResolver>();

        Assert.Same(resolver, resolved);
    }

    #endregion

    /// <summary>
    /// A resolver of a host's own, which no test calls.
    /// </summary>
    private sealed class StubX509ChainKeyResolver : IX509ChainKeyResolver
    {
        /// <inheritdoc />
        public ValueTask<IEnumerable<SecretKey>> ResolveAsync(
            JoseToken token,
            IReadOnlyList<X509Certificate2> trustAnchors,
            X509RevocationMode revocationMode,
            IPropertyBag propertyBag,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
