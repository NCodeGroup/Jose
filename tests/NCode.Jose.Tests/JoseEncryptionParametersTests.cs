// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Secrets;

namespace NCode.Jose.Tests;

// The parameters copy the recipients when they are set (ADR-1686).
public sealed class JoseEncryptionParametersTests
{
    /// <summary>
    /// Creates a service provider that registers the Secrets and JOSE libraries.
    /// </summary>
    /// <returns>The service provider.</returns>
    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Gets the <c>A256GCM</c> content-encryption algorithm from a service provider.
    /// </summary>
    /// <param name="provider">The service provider that registers the JOSE library.</param>
    /// <returns>The algorithm.</returns>
    private static AuthenticatedEncryptionAlgorithm GetAes256Gcm(ServiceProvider provider)
    {
        var collection = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(
            collection.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
                out var algorithm
            )
        );
        return algorithm;
    }

    #region Recipients Property Tests

    [Fact]
    public async Task Recipients_WhenSet_HoldsAnImmutableArray()
    {
        await using var provider = CreateProvider();

        var parameters = new JoseEncryptionParameters(GetAes256Gcm(provider)) { Recipients = [] };

        Assert.IsType<ImmutableArray<JoseRecipientParameters>>(parameters.Recipients);
    }

    [Fact]
    public async Task Recipients_WhenNull_ThrowsArgumentNullException()
    {
        await using var provider = CreateProvider();
        var algorithm = GetAes256Gcm(provider);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new JoseEncryptionParameters(algorithm) { Recipients = null! }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
