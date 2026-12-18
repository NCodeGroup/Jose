# Benchmark Baseline

The results of every benchmark of this project from one run:

- Machine: AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores, Windows 11 (10.0.28000.3784/26H1/2026Update)
- Runtime: .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4, built with the .NET SDK 10.0.405
- Job: BenchmarkDotNet's ShortRun, one launch per benchmark with three warmup and three measured iterations
- Command: `dotnet run --configuration Release --project benchmarks/NCode.Jose.Benchmarks -- --job short`
- Date: 2026-12-18

A short job's error is wide: compare another run with these numbers only when it comes from the same machine
and job, and read a difference within the error as noise. A short job's mean can move by more than its error from
one run to the next: when a check on one row fails against a threshold, run the same command once more before
concluding the code changed, and judge a row the change doesn't touch by whether it moves at all. Each table's
header repeats the machine and runtime.

Verification with an RSA, EC or ML-DSA key that holds only its public half goes through the key, which keeps the
platform object it verifies with across verifications, so the `Verify` rows of `AsymmetricKeyBenchmarks` come
close to its `VerifyWithHeldKey` rows.

Encryption with `RSA-OAEP-256` to an RSA key that holds only its public half goes through the key as well, which
encrypts with the platform object it keeps across encryptions
([NCode.Secrets ADR-1706](https://github.com/NCodeGroup/Secrets/blob/v1.8.0/docs/decisions/1706-a-public-rsa-key-encrypts-with-the-net-objects-its-pool-keeps-as-it-verifies-with-them.md)),
so the `Encrypt` row of `JweBenchmarks` for `RSA-OAEP-256` imports no key. The `JweBenchmarks` section comes from a
second run of the same command with `--filter '*JweBenchmarks*'` added, on the same machine and job
([#455](https://github.com/NCodeGroup/Jose/issues/455)).

## AsymmetricKeyBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method            | Algorithm | Mean       | Error       | StdDev     | Allocated |
|------------------ |---------- |-----------:|------------:|-----------:|----------:|
| **Sign**              | **ES256**     | **881.564 μs** | **550.0222 μs** | **30.1486 μs** |     **817 B** |
| Verify            | ES256     | 101.156 μs |  13.8278 μs |  0.7579 μs |      64 B |
| ExportPrivateKey  | ES256     | 626.728 μs | 273.6219 μs | 14.9981 μs |     537 B |
| ExportPublicKey   | ES256     | 452.656 μs |  33.9967 μs |  1.8635 μs |     776 B |
| SignWithHeldKey   | ES256     | 125.628 μs |   9.9185 μs |  0.5437 μs |      64 B |
| VerifyWithHeldKey | ES256     | 100.266 μs |  26.3480 μs |  1.4442 μs |     120 B |
| **Sign**              | **ML-DSA-65** | **573.557 μs** | **202.3740 μs** | **11.0928 μs** |     **416 B** |
| Verify            | ML-DSA-65 |  44.787 μs |   8.8900 μs |  0.4873 μs |         - |
| ExportPrivateKey  | ML-DSA-65 | 161.562 μs |  39.8332 μs |  2.1834 μs |     416 B |
| ExportPublicKey   | ML-DSA-65 |  89.573 μs |   3.0459 μs |  0.1670 μs |      72 B |
| SignWithHeldKey   | ML-DSA-65 | 411.888 μs | 107.9325 μs |  5.9161 μs |         - |
| VerifyWithHeldKey | ML-DSA-65 |  44.769 μs |   5.1798 μs |  0.2839 μs |         - |
| **Sign**              | **RS256**     | **777.562 μs** |  **40.3455 μs** |  **2.2115 μs** |    **1712 B** |
| Verify            | RS256     |   9.329 μs |   0.8651 μs |  0.0474 μs |      56 B |
| ExportPrivateKey  | RS256     | 471.704 μs |  55.9687 μs |  3.0678 μs |    1656 B |
| ExportPublicKey   | RS256     |   8.633 μs |   0.6024 μs |  0.0330 μs |     456 B |
| SignWithHeldKey   | RS256     | 302.597 μs |  24.5156 μs |  1.3438 μs |      56 B |
| VerifyWithHeldKey | RS256     |   9.343 μs |   1.0867 μs |  0.0596 μs |      56 B |

## CoseBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method | Mean     | Error     | StdDev  | Allocated |
|------- |---------:|----------:|--------:|----------:|
| Sign   | 825.4 μs | 125.58 μs | 6.88 μs |  12.31 KB |
| Verify | 110.7 μs |  70.67 μs | 3.87 μs |    5.7 KB |

## JoseMetricsBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method     | Mean       | Error     | StdDev    | Median     | Allocated |
|----------- |-----------:|----------:|----------:|-----------:|----------:|
| CheckSign  |  0.0037 ns | 0.0887 ns | 0.0049 ns |  0.0020 ns |         - |
| RecordSign | 18.1750 ns | 3.2104 ns | 0.1760 ns | 18.1131 ns |         - |

## JweBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method  | Algorithm    | Mean       | Error         | StdDev     | Gen0   | Allocated |
|-------- |------------- |-----------:|--------------:|-----------:|-------:|----------:|
| **Encrypt** | **A256GCMKW**    |   **5.477 μs** |    **10.8313 μs** |  **0.5937 μs** | **0.0458** |    **2.8 KB** |
| Decrypt | A256GCMKW    |   4.941 μs |     0.6901 μs |  0.0378 μs | 0.0381 |   2.08 KB |
| **Encrypt** | **RSA-OAEP-256** |  **12.209 μs** |     **1.0555 μs** |  **0.0579 μs** | **0.0305** |   **2.95 KB** |
| Decrypt | RSA-OAEP-256 | 862.504 μs | 1,806.0434 μs | 98.9953 μs |      - |   3.24 KB |

## JwkSetBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method | Mean     | Error     | StdDev    | Gen0   | Allocated |
|------- |---------:|----------:|----------:|-------:|----------:|
| Parse  | 1.440 μs | 0.5887 μs | 0.0323 μs | 0.0534 |   2.65 KB |

## JwsBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method | Algorithm | Mean       | Error       | StdDev    | Gen0   | Gen1   | Gen2   | Allocated |
|------- |---------- |-----------:|------------:|----------:|-------:|-------:|-------:|----------:|
| **Sign**   | **Ed25519**   |  **96.866 μs** |  **47.2218 μs** | **2.5884 μs** |      **-** |      **-** |      **-** |   **1.81 KB** |
| Verify | Ed25519   | 235.227 μs |  56.0410 μs | 3.0718 μs |      - |      - |      - |   1.36 KB |
| **Sign**   | **ES256**     | **835.852 μs** |  **72.9976 μs** | **4.0012 μs** |      **-** |      **-** |      **-** |   **2.27 KB** |
| Verify | ES256     | 110.779 μs |  38.6619 μs | 2.1192 μs |      - |      - |      - |    1.3 KB |
| **Sign**   | **HS256**     |   **2.375 μs** |   **0.7901 μs** | **0.0433 μs** | **0.0229** |      **-** |      **-** |   **1.46 KB** |
| Verify | HS256     |   2.443 μs |   0.0901 μs | 0.0049 μs | 0.0267 |      - |      - |   1.38 KB |
| **Sign**   | **ML-DSA-65** | **590.883 μs** | **106.2461 μs** | **5.8237 μs** | **1.9531** | **1.9531** | **1.9531** |  **27.56 KB** |
| Verify | ML-DSA-65 |  47.311 μs |   5.9137 μs | 0.3241 μs |      - |      - |      - |   1.26 KB |
| **Sign**   | **RS256**     | **788.366 μs** | **165.7494 μs** | **9.0853 μs** |      **-** |      **-** |      **-** |   **4.14 KB** |
| Verify | RS256     |  10.537 μs |   1.9872 μs | 0.1089 μs | 0.0153 |      - |      - |   1.27 KB |

## JwtBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method                 | Mean       | Error     | StdDev   | Allocated |
|----------------------- |-----------:|----------:|---------:|----------:|
| Issue                  |   835.5 μs | 148.57 μs |  8.14 μs |   3.41 KB |
| Validate               |   118.6 μs |  41.67 μs |  2.28 μs |   3.06 KB |
| ValidateCachedKeySet   |   117.3 μs |   8.48 μs |  0.46 μs |   3.24 KB |
| ValidateUncachedKeySet | 3,024.8 μs | 639.21 μs | 35.04 μs |  20.96 KB |

## SdJwtBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method  | Mean       | Error      | StdDev   | Allocated |
|-------- |-----------:|-----------:|---------:|----------:|
| Issue   |   860.2 μs |   115.9 μs |  6.35 μs |   9.52 KB |
| Present |   856.4 μs |   192.0 μs | 10.53 μs |  16.09 KB |
| Verify  | 3,104.2 μs | 1,030.5 μs | 56.49 μs |  29.11 KB |

## TelemetryBenchmarks

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.28000.3784/26H1/2026Update)
AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores
.NET SDK 10.0.405
  [Host]   : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4
  ShortRun : .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4

Job=ShortRun  IterationCount=3  LaunchCount=1
WarmupCount=3

```
| Method            | Mean     | Error      | StdDev    | Gen0   | Allocated |
|------------------ |---------:|-----------:|----------:|-------:|----------:|
| SignHs256         | 2.337 μs |  0.9958 μs | 0.0546 μs | 0.0229 |   1.46 KB |
| VerifyHs256       | 2.433 μs |  0.0833 μs | 0.0046 μs | 0.0267 |   1.38 KB |
| ValidateHs256Jwt  | 3.191 μs |  0.6693 μs | 0.0367 μs | 0.0420 |   2.13 KB |
| EncodeCoseMac0    | 2.485 μs |  0.7020 μs | 0.0385 μs | 0.2327 |  11.59 KB |
| VerifyCoseMac0    | 2.544 μs |  0.3326 μs | 0.0182 μs | 0.1183 |   5.81 KB |
| ValidateCwtMac0   | 3.720 μs |  0.4850 μs | 0.0266 μs | 0.2441 |  12.09 KB |
| EncryptDirA256Gcm | 3.596 μs |  0.9570 μs | 0.0525 μs | 0.0305 |   2.21 KB |
| DecryptDirA256Gcm | 4.101 μs | 15.2984 μs | 0.8386 μs | 0.0305 |   1.62 KB |
