// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;
using NCode.Jose;
using NCode.Jose.Secrets;

namespace NCode.Cwt.Tests;

/// <summary>
/// The C# sample of src/NCode.Cwt/README.md, which dotnet mdsnippets copies into it (ADR-1570).
/// </summary>
public class ReadmeSamplesTests
{
    [Fact]
    public async Task CwtRegistrationSample_RegistersTheIssuerAndValidator()
    {
        var services = new ServiceCollection();

        // begin-snippet: CwtRegistration
        services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary().AddCwtLibrary();
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        _ = provider.GetRequiredService<ICwtIssuer>();
        _ = provider.GetRequiredService<ICwtValidator>();
    }
}
