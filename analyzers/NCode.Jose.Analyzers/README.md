# NCode.Jose.Analyzers

The repository's own Roslyn analyzers. Every project of NCode.Jose but this one and its tests loads them at build time,
and no package ships them
([ADR-1549](../../docs/decisions/1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)):

- `NCJ0001` fails the build on a field an auto-property could replace.
- `NCJ0002` fails the build on an own async method that returns `Task` where `ValueTask` fits, and `NCJ0003` on one
  that doesn't take a `CancellationToken` last.
- `NCJ0006` fails the build on a call, an await or an object creation nested in another call's arguments, in
  production code only.
- `NCJ0007` fails the build on a `using` without `await`, or a `Dispose()` call outside a lambda converted to an
  expression tree, on a value whose type implements `IAsyncDisposable`, in tests only
  ([ADR-1678](../../docs/decisions/1678-a-test-disposes-an-asynchronously-disposable-value-with-await-using-which-an-analyzer-rule-enforces.md),
  [ADR-1723](../../docs/decisions/1723-ncj0007-skips-a-dispose-call-inside-a-lambda-converted-to-an-expression-tree.md)).

Their tests are in `tests/NCode.Jose.Analyzers.Tests`.
