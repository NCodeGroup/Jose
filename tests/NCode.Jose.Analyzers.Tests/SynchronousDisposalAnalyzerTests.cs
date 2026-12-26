// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Globalization;
using Microsoft.CodeAnalysis;
using Xunit;

namespace NCode.Jose.Analyzers;

// See ADR-1678.
public class SynchronousDisposalAnalyzerTests
{
    /// <summary>
    /// Puts statements into an asynchronous method that holds an asynchronously disposable provider and a synchronously
    /// disposable value, beside a provider that implements both of its interfaces explicitly.
    /// </summary>
    /// <param name="body">The statements of the method.</param>
    /// <returns>The source of a compilation unit.</returns>
    private static string Wrap(string body) => $$"""
        using System;
        using System.IO;
        using System.Linq.Expressions;
        using System.Threading.Tasks;

        sealed class Provider : IDisposable, IAsyncDisposable
        {
            public void Dispose() { }

            public void Dispose(bool disposing) { }

            public ValueTask DisposeAsync() => default;
        }

        sealed class SyncOnly : IDisposable
        {
            public void Dispose() { }
        }

        sealed class ExplicitProvider : IDisposable, IAsyncDisposable
        {
            void IDisposable.Dispose() { }

            ValueTask IAsyncDisposable.DisposeAsync() => default;
        }

        class C
        {
            static Provider Make() => new Provider();

            static async Task M(Provider provider, SyncOnly syncOnly)
            {
        {{body}}
            }
        }
        """;

    /// <summary>
    /// Runs the analyzer under test over a source.
    /// </summary>
    /// <param name="source">The source to analyze.</param>
    /// <param name="cancellationToken">The token that cancels the analysis.</param>
    /// <returns>The diagnostics the analyzer reports.</returns>
    private static ValueTask<ImmutableArray<Diagnostic>> AnalyzeAsync(
        string source,
        CancellationToken cancellationToken
    ) => AnalyzerHarness.AnalyzeAsync(source, new SynchronousDisposalAnalyzer(), cancellationToken);

    /// <summary>
    /// Asserts that the analyzer reports an error <c>NCJ0007</c> at each expected text of a method body, in order, and
    /// nothing else.
    /// </summary>
    /// <param name="body">The statements of the method.</param>
    /// <param name="expectedTexts">The text of each reported location, in source order.</param>
    /// <param name="cancellationToken">The token that cancels the analysis.</param>
    private static async ValueTask AssertReportsAsync(
        string body,
        string[] expectedTexts,
        CancellationToken cancellationToken
    )
    {
        var source = Wrap(body);
        var diagnostics = await AnalyzeAsync(source, cancellationToken);

        var ordered = diagnostics
            .OrderBy(diagnostic => diagnostic.Location.SourceSpan.Start)
            .ToArray();
        Assert.All(ordered, diagnostic =>
        {
            Assert.Equal("NCJ0007", diagnostic.Id);
            Assert.Equal(DiagnosticSeverity.Error, diagnostic.Severity);
        });

        var actualTexts = ordered
            .Select(diagnostic =>
                source.Substring(
                    diagnostic.Location.SourceSpan.Start,
                    diagnostic.Location.SourceSpan.Length
                )
            )
            .ToArray();
        Assert.Equal(expectedTexts, actualTexts);
    }

    #region Initialize Tests

    /// <summary>
    /// Verifies that a using declaration without await of an asynchronously disposable value is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingDeclaration_ReportsDeclarator()
    {
        await AssertReportsAsync(
            "        using var owned = new Provider();",
            ["owned = new Provider()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that each variable of a using declaration that declares several is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingDeclarationOfManyVariables_ReportsEach()
    {
        await AssertReportsAsync(
            "        using Provider first = new(), second = new();",
            ["first = new()", "second = new()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a using statement without await that declares its variable is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingStatementWithDeclaration_ReportsDeclarator()
    {
        await AssertReportsAsync(
            "        using (var owned = new Provider()) { }",
            ["owned = new Provider()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a using statement without await that disposes an expression is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingStatementWithExpression_ReportsExpression()
    {
        await AssertReportsAsync("        using (Make()) { }", ["Make()"], CancellationToken.None);
    }

    /// <summary>
    /// Verifies that a cast to <see cref="IDisposable" /> does not hide the type a using statement disposes.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingStatementWithCastToDisposable_ReportsCast()
    {
        await AssertReportsAsync(
            "        using ((IDisposable)provider) { }",
            ["(IDisposable)provider"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a value typed as <see cref="IAsyncDisposable" /> itself is reported when a cast to
    /// <see cref="IDisposable" /> lets a using statement dispose it.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingStatementWithCastOfAnAsyncDisposableValue_ReportsCast()
    {
        await AssertReportsAsync(
            "        IAsyncDisposable asyncOnly = provider;\n        using ((IDisposable)asyncOnly) { }",
            ["(IDisposable)asyncOnly"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a type that implements <see cref="IAsyncDisposable" /> through its base type is reported:
    /// <see cref="MemoryStream" /> takes the interface from <see cref="Stream" /> and does not declare it again.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingDeclarationOfAStream_ReportsDeclarator()
    {
        await AssertReportsAsync(
            "        using var stream = new MemoryStream();",
            ["stream = new MemoryStream()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a type that implements <see cref="IDisposable" /> and <see cref="IAsyncDisposable" /> explicitly
    /// is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingDeclarationOfAnExplicitImplementation_ReportsDeclarator()
    {
        await AssertReportsAsync(
            "        using var owned = new ExplicitProvider();",
            ["owned = new ExplicitProvider()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a value of a type parameter whose constraints include <see cref="IAsyncDisposable" /> is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingStatementOfAnAsyncDisposableTypeParameter_ReportsExpression()
    {
        await AssertReportsAsync(
            "        static void Close<T>(T value) where T : IDisposable, IAsyncDisposable { using (value) { } }",
            ["value"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to Dispose() of a type parameter constrained to <see cref="Stream" /> is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallOnAStreamTypeParameter_ReportsCall()
    {
        await AssertReportsAsync(
            "        static void Close<T>(T value) where T : Stream { value.Dispose(); }",
            ["value.Dispose()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that an await using declaration is not reported.
    /// </summary>
    [Fact]
    public async Task Initialize_AwaitUsingDeclaration_ReportsNothing()
    {
        await AssertReportsAsync(
            "        await using var owned = new Provider();",
            [],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that an await using statement is not reported.
    /// </summary>
    [Fact]
    public async Task Initialize_AwaitUsingStatement_ReportsNothing()
    {
        await AssertReportsAsync(
            "        await using (var owned = new Provider()) { }",
            [],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a using declaration of a value that is only synchronously disposable is not reported.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingOfSynchronouslyDisposableOnly_ReportsNothing()
    {
        await AssertReportsAsync(
            "        using var owned = new SyncOnly();",
            [],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to the parameterless Dispose() of an asynchronously disposable value is reported.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCall_ReportsCall()
    {
        await AssertReportsAsync(
            "        provider.Dispose();",
            ["provider.Dispose()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a null-conditional call to Dispose() is reported at the call it makes.
    /// </summary>
    [Fact]
    public async Task Initialize_ConditionalDisposeCall_ReportsCall()
    {
        await AssertReportsAsync(
            "        provider?.Dispose();",
            [".Dispose()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a cast to <see cref="IDisposable" /> does not hide the type whose Dispose() is called.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallThroughCastToDisposable_ReportsCall()
    {
        await AssertReportsAsync(
            "        ((IDisposable)provider).Dispose();",
            ["((IDisposable)provider).Dispose()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to Dispose() inside a lambda converted to a delegate is reported, since the delegate makes
    /// the call when it runs.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallInADelegateLambda_ReportsCall()
    {
        await AssertReportsAsync(
            "        Action<Provider> close = x => x.Dispose();",
            ["x.Dispose()"],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to Dispose() inside a delegate lambda is reported in a compilation that does not reference
    /// <c>System.Linq.Expressions</c>, where no lambda can be converted to an expression tree.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallInADelegateLambdaWithoutExpressionTrees_ReportsCall()
    {
        var source = Wrap("        Action<Provider> close = x => x.Dispose();");

        var diagnostics = await AnalyzerHarness.AnalyzeWithoutAssemblyAsync(
            source,
            new SynchronousDisposalAnalyzer(),
            "System.Linq.Expressions.dll",
            CancellationToken.None
        );

        var diagnostic = Assert.Single(diagnostics);
        Assert.Equal("NCJ0007", diagnostic.Id);
        var span = diagnostic.Location.SourceSpan;
        Assert.Equal("x.Dispose()", source.Substring(span.Start, span.Length));
    }

    /// <summary>
    /// Verifies that a call to Dispose() inside a lambda converted to an expression tree, such as the one a mock's
    /// setup takes, is not reported, since the tree describes the call without making it.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallInAnExpressionTree_ReportsNothing()
    {
        await AssertReportsAsync(
            "        static void Setup(Expression<Action<Provider>> call) { }\n        Setup(x => x.Dispose());",
            [],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to Dispose() inside a lambda converted to <c>LambdaExpression</c>, a base type of every
    /// expression tree of a lambda, is not reported.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallInALambdaTypedAsLambdaExpression_ReportsNothing()
    {
        await AssertReportsAsync(
            "        LambdaExpression call = (Provider x) => x.Dispose();",
            [],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to Dispose() inside a lambda nested in an expression tree is not reported, since the tree
    /// holds the nested lambda as data too.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallInALambdaNestedInAnExpressionTree_ReportsNothing()
    {
        await AssertReportsAsync(
            "        Expression<Action<Provider[]>> call = all => Array.ForEach(all, x => x.Dispose());",
            [],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to DisposeAsync() is not reported.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeAsyncCall_ReportsNothing()
    {
        await AssertReportsAsync(
            "        await provider.DisposeAsync();",
            [],
            CancellationToken.None
        );
    }

    /// <summary>
    /// Verifies that a call to a Dispose overload that takes an argument is not reported.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallWithArgument_ReportsNothing()
    {
        await AssertReportsAsync("        provider.Dispose(true);", [], CancellationToken.None);
    }

    /// <summary>
    /// Verifies that a call to Dispose() of a value that is only synchronously disposable is not reported.
    /// </summary>
    [Fact]
    public async Task Initialize_DisposeCallOnSynchronouslyDisposableOnly_ReportsNothing()
    {
        await AssertReportsAsync("        syncOnly.Dispose();", [], CancellationToken.None);
    }

    /// <summary>
    /// Verifies that the message names the disposed type without the nullable annotation a var local takes.
    /// </summary>
    [Fact]
    public async Task Initialize_UsingDeclarationInANullableContext_NamesTheTypeWithoutItsAnnotation()
    {
        var source = Wrap("#nullable enable\n        using var owned = new Provider();");

        var diagnostics = await AnalyzeAsync(source, CancellationToken.None);

        var diagnostic = Assert.Single(diagnostics);
        var message = diagnostic.GetMessage(CultureInfo.InvariantCulture);
        Assert.Equal(
            "'Provider' implements IAsyncDisposable; dispose it with await using or DisposeAsync",
            message
        );
    }

    /// <summary>
    /// Verifies that generated code is not analyzed.
    /// </summary>
    [Fact]
    public async Task Initialize_GeneratedCode_ReportsNothing()
    {
        var body = Wrap("        using var owned = new Provider();");
        var source = "// <auto-generated/>\n" + body;

        var diagnostics = await AnalyzeAsync(source, CancellationToken.None);

        Assert.Empty(diagnostics);
    }

    #endregion

    #region SupportedDiagnostics Property Tests

    /// <summary>
    /// Verifies that the rule is an error that is enabled by default.
    /// </summary>
    [Fact]
    public void SupportedDiagnostics_Rule_IsEnabledError()
    {
        var descriptor = Assert.Single(new SynchronousDisposalAnalyzer().SupportedDiagnostics);

        Assert.Equal("NCJ0007", descriptor.Id);
        Assert.Equal(DiagnosticSeverity.Error, descriptor.DefaultSeverity);
        Assert.True(descriptor.IsEnabledByDefault);
    }

    #endregion
}
