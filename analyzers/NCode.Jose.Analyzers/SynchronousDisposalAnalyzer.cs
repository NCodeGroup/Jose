// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace NCode.Jose.Analyzers;

/// <summary>
/// Reports a synchronous disposal of a value whose type implements <c>IAsyncDisposable</c>: a
/// <see langword="using" /> declaration or statement without <see langword="await" />, or a call to its
/// <c>Dispose()</c>. A call inside a lambda converted to an expression tree is not reported: the tree describes the
/// call without making it.
/// </summary>
// See ADR-1678 and ADR-1723.
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class SynchronousDisposalAnalyzer : DiagnosticAnalyzer
{
    /// <summary>
    /// The identifier of the diagnostic that reports a synchronous disposal of an asynchronously disposable value.
    /// </summary>
    public const string DiagnosticId = "NCJ0007";

    /// <summary>
    /// The metadata name of <c>IAsyncDisposable</c>.
    /// </summary>
    private const string AsyncDisposableMetadataName = "System.IAsyncDisposable";

    /// <summary>
    /// The metadata name of <c>Expression</c>, a base type of every expression tree.
    /// </summary>
    private const string ExpressionMetadataName = "System.Linq.Expressions.Expression";

    /// <summary>
    /// Gets the descriptor of the diagnostic that reports a synchronous disposal of an asynchronously disposable value.
    /// </summary>
    private static DiagnosticDescriptor Rule { get; } =
        new(
            DiagnosticId,
            title: "Dispose an asynchronously disposable value with await using",
            messageFormat: "'{0}' implements IAsyncDisposable; dispose it with await using or DisposeAsync",
            category: "Reliability",
            defaultSeverity: DiagnosticSeverity.Error,
            isEnabledByDefault: true,
            description: "A value whose type implements IAsyncDisposable, such as a ServiceProvider, is disposed with await using or a call to DisposeAsync. The rule reports a using declaration or a using statement without await, and a call to the value's parameterless Dispose(), also through a cast to IDisposable. A Dispose() call inside a lambda converted to an expression tree, such as a mock's setup, is not reported, since the tree describes the call without making it. A ServiceProvider that holds a service which implements only IAsyncDisposable throws from a synchronous Dispose(). Generated code is not analyzed.",
            helpLinkUri: "https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1678-a-test-disposes-an-asynchronously-disposable-value-with-await-using-which-an-analyzer-rule-enforces.md"
        );

    /// <summary>
    /// Registers the analysis of <see langword="using" /> declarations, <see langword="using" /> statements and calls
    /// with the symbols of <c>IAsyncDisposable</c> and <c>Expression</c> that the compilation resolves.
    /// </summary>
    /// <param name="context">The context of the compilation that starts.</param>
    private static void OnCompilationStart(CompilationStartAnalysisContext context)
    {
        var compilation = context.Compilation;
        var asyncDisposableType = compilation.GetTypeByMetadataName(AsyncDisposableMetadataName);
        if (asyncDisposableType is null)
        {
            return;
        }

        context.RegisterOperationAction(
            operationContext => AnalyzeUsing(operationContext, asyncDisposableType),
            OperationKind.Using
        );
        context.RegisterOperationAction(
            operationContext => AnalyzeUsingDeclaration(operationContext, asyncDisposableType),
            OperationKind.UsingDeclaration
        );
        // A compilation that references no System.Linq.Expressions holds no expression tree.
        var expressionType = compilation.GetTypeByMetadataName(ExpressionMetadataName);
        context.RegisterOperationAction(
            operationContext =>
                AnalyzeInvocation(operationContext, asyncDisposableType, expressionType),
            OperationKind.Invocation
        );
    }

    /// <summary>
    /// Reports each resource of a <see langword="using" /> statement without <see langword="await" /> whose type
    /// implements <c>IAsyncDisposable</c>.
    /// </summary>
    /// <param name="context">The context of the <see langword="using" /> statement.</param>
    /// <param name="asyncDisposableType">The symbol of <c>IAsyncDisposable</c>.</param>
    private static void AnalyzeUsing(
        OperationAnalysisContext context,
        INamedTypeSymbol asyncDisposableType
    )
    {
        var operation = (IUsingOperation)context.Operation;
        if (operation.IsAsynchronous)
        {
            return;
        }

        AnalyzeResources(context, operation.Resources, asyncDisposableType);
    }

    /// <summary>
    /// Reports each variable of a <see langword="using" /> declaration without <see langword="await" /> whose type
    /// implements <c>IAsyncDisposable</c>.
    /// </summary>
    /// <param name="context">The context of the <see langword="using" /> declaration.</param>
    /// <param name="asyncDisposableType">The symbol of <c>IAsyncDisposable</c>.</param>
    private static void AnalyzeUsingDeclaration(
        OperationAnalysisContext context,
        INamedTypeSymbol asyncDisposableType
    )
    {
        var operation = (IUsingDeclarationOperation)context.Operation;
        if (operation.IsAsynchronous)
        {
            return;
        }

        AnalyzeResources(context, operation.DeclarationGroup, asyncDisposableType);
    }

    /// <summary>
    /// Reports each variable a <see langword="using" /> declares, or the expression it disposes, whose type implements
    /// <c>IAsyncDisposable</c>.
    /// </summary>
    /// <param name="context">The context of the <see langword="using" /> declaration or statement.</param>
    /// <param name="resources">The variables the <see langword="using" /> declares, or the expression it disposes.</param>
    /// <param name="asyncDisposableType">The symbol of <c>IAsyncDisposable</c>.</param>
    private static void AnalyzeResources(
        OperationAnalysisContext context,
        IOperation resources,
        INamedTypeSymbol asyncDisposableType
    )
    {
        if (resources is IVariableDeclarationGroupOperation group)
        {
            foreach (var declaration in group.Declarations)
            {
                foreach (var declarator in declaration.Declarators)
                {
                    var localType = declarator.Symbol.Type;
                    if (IsAsyncDisposable(localType, asyncDisposableType))
                    {
                        Report(context, localType, declarator.Syntax);
                    }
                }
            }

            return;
        }

        var resource = Unwrap(resources);
        if (
            resource.Type is { } resourceType
            && IsAsyncDisposable(resourceType, asyncDisposableType)
        )
        {
            Report(context, resourceType, resources.Syntax);
        }
    }

    /// <summary>
    /// Reports a call to the parameterless <c>Dispose()</c> of a value whose type implements
    /// <c>IAsyncDisposable</c>, unless a lambda around the call is converted to an expression tree.
    /// </summary>
    /// <param name="context">The context of the call.</param>
    /// <param name="asyncDisposableType">The symbol of <c>IAsyncDisposable</c>.</param>
    /// <param name="expressionType">
    /// The symbol of <c>Expression</c>, or <see langword="null" /> when the compilation does not reference it.
    /// </param>
    private static void AnalyzeInvocation(
        OperationAnalysisContext context,
        INamedTypeSymbol asyncDisposableType,
        INamedTypeSymbol? expressionType
    )
    {
        var operation = (IInvocationOperation)context.Operation;
        var method = operation.TargetMethod;
        if (
            method.Name != "Dispose"
            || method.Parameters.Length != 0
            || !method.ReturnsVoid
            || operation.Instance is null
            || IsInExpressionTree(operation, expressionType)
        )
        {
            return;
        }

        var receiver = Unwrap(operation.Instance);
        if (
            receiver.Type is { } receiverType
            && IsAsyncDisposable(receiverType, asyncDisposableType)
        )
        {
            Report(context, receiverType, operation.Syntax);
        }
    }

    /// <summary>
    /// Removes the conversions around a value, so a cast to <c>IDisposable</c> hides no type.
    /// </summary>
    /// <param name="operation">The value to unwrap.</param>
    /// <returns>The value inside every conversion around it.</returns>
    private static IOperation Unwrap(IOperation operation)
    {
        var current = operation;
        while (current is IConversionOperation conversion)
        {
            current = conversion.Operand;
        }

        return current;
    }

    /// <summary>
    /// Determines whether an operation lies inside a lambda converted to an expression tree, directly or through a
    /// lambda nested in it.
    /// </summary>
    /// <param name="operation">The operation to inspect.</param>
    /// <param name="expressionType">
    /// The symbol of <c>Expression</c>, or <see langword="null" /> when the compilation does not reference it.
    /// </param>
    /// <returns>
    /// <see langword="true" /> when a lambda around the operation is converted to an expression tree; otherwise,
    /// <see langword="false" />.
    /// </returns>
    private static bool IsInExpressionTree(IOperation operation, INamedTypeSymbol? expressionType)
    {
        if (expressionType is null)
        {
            return false;
        }

        for (var current = operation.Parent; current is not null; current = current.Parent)
        {
            if (
                current is IAnonymousFunctionOperation
                && current.Parent?.Type is { } convertedType
                && IsExpressionType(convertedType, expressionType)
            )
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether a type is or derives from <c>Expression</c>, as the type of every expression tree does.
    /// </summary>
    /// <param name="type">The type to inspect.</param>
    /// <param name="expressionType">The symbol of <c>Expression</c>.</param>
    /// <returns>
    /// <see langword="true" /> when the type is or derives from <c>Expression</c>; otherwise,
    /// <see langword="false" />.
    /// </returns>
    private static bool IsExpressionType(ITypeSymbol type, INamedTypeSymbol expressionType)
    {
        for (ITypeSymbol? current = type; current is not null; current = current.BaseType)
        {
            if (SymbolEqualityComparer.Default.Equals(current, expressionType))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Reports a diagnostic at a syntax node that synchronously disposes a value of an asynchronously disposable type.
    /// </summary>
    /// <param name="context">The context of the operation to report in.</param>
    /// <param name="type">The asynchronously disposable type of the value that is disposed.</param>
    /// <param name="syntax">The syntax node to report at.</param>
    private static void Report(
        OperationAnalysisContext context,
        ITypeSymbol type,
        SyntaxNode syntax
    )
    {
        var unannotatedType = type.WithNullableAnnotation(NullableAnnotation.None);
        var typeName = unannotatedType.ToDisplayString(
            SymbolDisplayFormat.MinimallyQualifiedFormat
        );
        var location = syntax.GetLocation();
        var diagnostic = Diagnostic.Create(Rule, location, typeName);
        context.ReportDiagnostic(diagnostic);
    }

    /// <summary>
    /// Determines whether a type is or implements <c>IAsyncDisposable</c>, or is a type parameter with a constraint
    /// type that is or implements it.
    /// </summary>
    /// <param name="type">The type to inspect.</param>
    /// <param name="asyncDisposableType">The symbol of <c>IAsyncDisposable</c>.</param>
    /// <returns>
    /// <see langword="true" /> when the type is or implements <c>IAsyncDisposable</c>, or is a type parameter with a
    /// constraint type that is or implements it; otherwise, <see langword="false" />.
    /// </returns>
    private static bool IsAsyncDisposable(ITypeSymbol type, INamedTypeSymbol asyncDisposableType)
    {
        if (SymbolEqualityComparer.Default.Equals(type, asyncDisposableType))
        {
            return true;
        }

        // A type parameter lists no interfaces of its own: its constraint types carry them.
        if (type is ITypeParameterSymbol typeParameter)
        {
            foreach (var constraintType in typeParameter.ConstraintTypes)
            {
                if (IsAsyncDisposable(constraintType, asyncDisposableType))
                {
                    return true;
                }
            }

            return false;
        }

        foreach (var candidate in type.AllInterfaces)
        {
            if (SymbolEqualityComparer.Default.Equals(candidate, asyncDisposableType))
            {
                return true;
            }
        }

        return false;
    }

    /// <inheritdoc />
    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [Rule];

    /// <inheritdoc />
    public override void Initialize(AnalysisContext context)
    {
        context.EnableConcurrentExecution();
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.RegisterCompilationStartAction(OnCompilationStart);
    }
}
