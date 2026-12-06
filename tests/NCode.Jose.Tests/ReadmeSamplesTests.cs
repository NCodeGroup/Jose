// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Secrets;

namespace NCode.Jose.Tests;

/// <summary>
/// The C# sample of src/NCode.Jose/README.md, which dotnet mdsnippets copies into it (ADR-1570).
/// </summary>
public class ReadmeSamplesTests
{
    [Fact]
    public async Task JoseRegistrationSample_RegistersTheSerializer()
    {
        var services = new ServiceCollection();

        // begin-snippet: JoseRegistration
        services.AddSecretsLibrary().AddJoseLibrary();
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        _ = provider.GetRequiredService<IJoseSerializer>();
    }
}
