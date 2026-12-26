// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Xunit;

namespace NCode.Jose.Analyzers;

internal static class AnalyzerHarness
{
    private static ImmutableArray<MetadataReference> References { get; } = LoadReferences();

    private static ImmutableArray<MetadataReference> LoadReferences()
    {
        var trustedAssemblies = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
        var paths = (trustedAssemblies ?? string.Empty).Split(
            Path.PathSeparator,
            StringSplitOptions.RemoveEmptyEntries
        );
        return [.. paths.Select(path => MetadataReference.CreateFromFile(path))];
    }

    /// <summary>
    /// Compiles a source text into an in-memory assembly with a given name, so a snippet can reference a type that an
    /// assembly outside the snippet declares.
    /// </summary>
    public static MetadataReference CreateReference(
        string assemblyName,
        string source,
        CancellationToken cancellationToken
    )
    {
        var tree = CSharpSyntaxTree.ParseText(
            source,
            new CSharpParseOptions(LanguageVersion.Latest),
            cancellationToken: cancellationToken
        );
        var compilation = CSharpCompilation.Create(
            assemblyName,
            [tree],
            References,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary)
        );

        using var stream = new MemoryStream();
        var result = compilation.Emit(stream, cancellationToken: cancellationToken);
        var message = string.Join(Environment.NewLine, result.Diagnostics);
        Assert.True(result.Success, message);

        var image = stream.ToArray();
        return MetadataReference.CreateFromImage(image);
    }

    public static ValueTask<ImmutableArray<Diagnostic>> AnalyzeAsync(
        string source,
        DiagnosticAnalyzer analyzer,
        CancellationToken cancellationToken
    ) => AnalyzeAsync(source, analyzer, [], cancellationToken);

    public static ValueTask<ImmutableArray<Diagnostic>> AnalyzeAsync(
        string source,
        DiagnosticAnalyzer analyzer,
        ImmutableArray<MetadataReference> additionalReferences,
        CancellationToken cancellationToken
    )
    {
        var references = References.AddRange(additionalReferences);
        return CompileAndAnalyzeAsync(source, analyzer, references, cancellationToken);
    }

    /// <summary>
    /// Runs an analyzer over a source compiled against every trusted platform assembly but one, so a test can check
    /// what the analyzer does in a compilation that does not reference that assembly.
    /// </summary>
    /// <param name="source">The source to analyze.</param>
    /// <param name="analyzer">The analyzer to run.</param>
    /// <param name="excludedFileName">
    /// The file name of the platform assembly to leave out, such as <c>System.Linq.Expressions.dll</c>.
    /// </param>
    /// <param name="cancellationToken">The token that cancels the analysis.</param>
    /// <returns>The diagnostics the analyzer reports.</returns>
    public static ValueTask<ImmutableArray<Diagnostic>> AnalyzeWithoutAssemblyAsync(
        string source,
        DiagnosticAnalyzer analyzer,
        string excludedFileName,
        CancellationToken cancellationToken
    )
    {
        var references = References.RemoveAll(reference =>
            string.Equals(
                Path.GetFileName(reference.Display),
                excludedFileName,
                StringComparison.Ordinal
            )
        );
        Assert.Equal(References.Length - 1, references.Length);
        return CompileAndAnalyzeAsync(source, analyzer, references, cancellationToken);
    }

    /// <summary>
    /// Compiles a source against a set of references, asserts that the compilation holds no error, and runs an
    /// analyzer over it.
    /// </summary>
    /// <param name="source">The source to analyze.</param>
    /// <param name="analyzer">The analyzer to run.</param>
    /// <param name="references">The references of the compilation.</param>
    /// <param name="cancellationToken">The token that cancels the analysis.</param>
    /// <returns>The diagnostics the analyzer reports.</returns>
    private static async ValueTask<ImmutableArray<Diagnostic>> CompileAndAnalyzeAsync(
        string source,
        DiagnosticAnalyzer analyzer,
        ImmutableArray<MetadataReference> references,
        CancellationToken cancellationToken
    )
    {
        var tree = CSharpSyntaxTree.ParseText(
            source,
            new CSharpParseOptions(LanguageVersion.Latest),
            cancellationToken: cancellationToken
        );
        var compilation = CSharpCompilation.Create(
            "Snippet",
            [tree],
            references,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true)
        );

        Assert.DoesNotContain(compilation.GetDiagnostics(cancellationToken), diagnostic =>
            diagnostic.Severity == DiagnosticSeverity.Error
        );

        return await compilation
            .WithAnalyzers([analyzer])
            .GetAnalyzerDiagnosticsAsync(cancellationToken);
    }
}
