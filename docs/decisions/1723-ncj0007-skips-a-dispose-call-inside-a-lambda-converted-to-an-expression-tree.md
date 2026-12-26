# 1723. NCJ0007 skips a Dispose() call inside a lambda converted to an expression tree

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** NCode Group
- **Amends:** 1678

## Context

[ADR-1678](1678-a-test-disposes-an-asynchronously-disposable-value-with-await-using-which-an-analyzer-rule-enforces.md)
has the analyzer rule `NCJ0007` report a call to the parameterless `Dispose()` of a value whose type implements
`IAsyncDisposable`. A lambda converted to an expression tree, an `Expression<TDelegate>` or its base types
`LambdaExpression` and `Expression` of `System.Linq.Expressions`, holds the calls in its body as data: the compiler
builds a tree that describes each call and makes none of them. A mocking library reads such a tree to learn which
member a setup stands for, as Moq's `Setup(x => x.Dispose())` does for a mock of an asynchronously disposable type,
and nothing is disposed there. Without an exception, the rule reports that call, and a test, or a repository that
copies the rule, needs a `#pragma warning disable NCJ0007` where nothing is disposed.

A lambda with a statement body can't be converted to an expression tree (compiler error CS0834), so no `using`
declaration or statement stands inside one.

## Decision

**`NCJ0007` reports no `Dispose()` call inside a lambda converted to an expression tree, nor inside a lambda nested in
one.**

1. **Expression trees.** The rule skips a call when a lambda around it is converted to a type that is or derives from
   `System.Linq.Expressions.Expression`, such as `Expression<Action<T>>` or `LambdaExpression`. A lambda nested in
   such a lambda is part of the same tree, so a call inside it is skipped too.
2. **Delegates.** A call inside a lambda converted to a delegate type, such as `Action<T>`, runs when the delegate
   runs, so the rule reports it, as ADR-1678 decision 1 says.
3. **using.** ADR-1678 decision 1 holds for `using` as written, since no `using` stands inside an expression tree.

## Options considered

- **A `#pragma warning disable NCJ0007` at each setup.** Rejected: the pragma marks a disposal that doesn't happen,
  and ADR-1678 decision 5 keeps the pragma for a test that checks a type's synchronous `Dispose()` itself.
- **Skip a call only in a lambda a known mocking library takes, such as Moq's `Setup` and `Verify`.** Rejected: the
  rule would keep a list of libraries and methods, which ADR-1678 decision 3 avoids for types, and every expression
  tree describes a call without making it.
- **Skip a call inside any expression tree (chosen).**

## Consequences

- A mock's setup or verification of `Dispose()` needs no pragma.
- An expression tree that a test compiles and invokes, such as through `Expression<TDelegate>.Compile()`, makes its
  calls when the compiled delegate runs, and the rule doesn't report a `Dispose()` in it.
- Smell: a `#pragma warning disable NCJ0007` around a lambda converted to an expression tree.

## References

- [ADR-1678](1678-a-test-disposes-an-asynchronously-disposable-value-with-await-using-which-an-analyzer-rule-enforces.md):
  A test disposes an asynchronously disposable value with await using, which an analyzer rule enforces
  — the rule this record amends
- [`analyzers/NCode.Jose.Analyzers/SynchronousDisposalAnalyzer.cs`](../../analyzers/NCode.Jose.Analyzers/SynchronousDisposalAnalyzer.cs)
  — the rule
- [#552](https://github.com/NCodeGroup/Jose/issues/552) (this decision)
