# Benchmark Baseline

The results of every benchmark of this project from one run:

- Machine: AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores, Windows 11 (10.0.28000.3784/26H1/2026Update)
- Runtime: .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4, built with the .NET SDK 10.0.405
- Job: BenchmarkDotNet's ShortRun, one launch per benchmark with three warmup and three measured iterations
- Command: `dotnet run --configuration Release --project benchmarks/NCode.Jose.Benchmarks -- --job short`
- Date: 2026-12-16

A short job's error is wide: compare another run with these numbers only when it comes from the same machine
and job, and read a difference within the error as noise. Each table's header repeats the machine and runtime.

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
| Method | Mean     | Error    | StdDev  | Allocated |
|------- |---------:|---------:|--------:|----------:|
| Sign   | 970.0 μs | 64.54 μs | 3.54 μs |  12.56 KB |
| Verify | 767.6 μs | 29.40 μs | 1.61 μs |   6.92 KB |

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
| Method     | Mean       | Error     | StdDev    | Allocated |
|----------- |-----------:|----------:|----------:|----------:|
| CheckSign  |  0.0279 ns | 0.0097 ns | 0.0005 ns |         - |
| RecordSign | 17.5969 ns | 0.0737 ns | 0.0040 ns |         - |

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
| Method  | Algorithm    | Mean       | Error       | StdDev    | Gen0   | Allocated |
|-------- |------------- |-----------:|------------:|----------:|-------:|----------:|
| **Encrypt** | **A256GCMKW**    |   **5.076 μs** |   **0.3400 μs** | **0.0186 μs** | **0.0458** |   **2.77 KB** |
| Decrypt | A256GCMKW    |   4.880 μs |   0.4769 μs | 0.0261 μs | 0.0305 |   2.08 KB |
| **Encrypt** | **RSA-OAEP-256** |  **20.868 μs** |   **2.7069 μs** | **0.1484 μs** | **0.0610** |   **3.37 KB** |
| Decrypt | RSA-OAEP-256 | 773.620 μs | 125.5058 μs | 6.8794 μs |      - |   3.24 KB |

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
| Parse  | 1.117 μs | 0.0557 μs | 0.0031 μs | 0.0534 |   2.65 KB |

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
| Method | Algorithm | Mean       | Error       | StdDev     | Gen0   | Allocated |
|------- |---------- |-----------:|------------:|-----------:|-------:|----------:|
| **Sign**   | **Ed25519**   | **685.086 μs** |   **8.3341 μs** |  **0.4568 μs** |      **-** |   **1.91 KB** |
| Verify | Ed25519   | 573.189 μs |  19.1275 μs |  1.0484 μs |      - |    1.3 KB |
| **Sign**   | **ES256**     | **961.685 μs** | **145.3744 μs** |  **7.9685 μs** |      **-** |    **2.6 KB** |
| Verify | ES256     | 768.250 μs | 119.3382 μs |  6.5413 μs |      - |   2.46 KB |
| **Sign**   | **HS256**     |   **2.221 μs** |   **0.0470 μs** |  **0.0026 μs** | **0.0305** |   **1.55 KB** |
| Verify | HS256     |   2.265 μs |   0.2003 μs |  0.0110 μs | 0.0267 |   1.32 KB |
| **Sign**   | **ML-DSA-65** | **568.337 μs** | **342.9530 μs** | **18.7984 μs** |      **-** |  **18.79 KB** |
| Verify | ML-DSA-65 | 134.865 μs |   8.1564 μs |  0.4471 μs |      - |   1.27 KB |
| **Sign**   | **RS256**     | **770.213 μs** |  **33.1365 μs** |  **1.8163 μs** |      **-** |   **4.24 KB** |
| Verify | RS256     |  18.767 μs |   0.9527 μs |  0.0522 μs | 0.0305 |   1.66 KB |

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
| Issue                  |   963.7 μs | 152.95 μs |  8.38 μs |   3.68 KB |
| Validate               |   778.0 μs | 106.37 μs |  5.83 μs |   4.22 KB |
| ValidateCachedKeySet   |   771.4 μs |  29.06 μs |  1.59 μs |    4.4 KB |
| ValidateUncachedKeySet | 2,938.4 μs | 521.73 μs | 28.60 μs |  19.93 KB |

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
| Method  | Mean       | Error    | StdDev   | Allocated |
|-------- |-----------:|---------:|---------:|----------:|
| Issue   |   988.7 μs | 317.8 μs | 17.42 μs |   9.89 KB |
| Present |   980.4 μs | 334.6 μs | 18.34 μs |  16.46 KB |
| Verify  | 3,865.7 μs | 879.0 μs | 48.18 μs |   30.1 KB |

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
| Method            | Mean     | Error     | StdDev    | Gen0   | Allocated |
|------------------ |---------:|----------:|----------:|-------:|----------:|
| SignHs256         | 2.278 μs | 0.1273 μs | 0.0070 μs | 0.0305 |   1.55 KB |
| VerifyHs256       | 2.300 μs | 0.1672 μs | 0.0092 μs | 0.0267 |   1.32 KB |
| ValidateHs256Jwt  | 2.951 μs | 0.2011 μs | 0.0110 μs | 0.0420 |   2.07 KB |
| EncodeCoseMac0    | 2.194 μs | 0.1108 μs | 0.0061 μs | 0.2327 |  11.59 KB |
| VerifyCoseMac0    | 2.334 μs | 0.0921 μs | 0.0050 μs | 0.1183 |   5.81 KB |
| ValidateCwtMac0   | 3.387 μs | 0.5678 μs | 0.0311 μs | 0.2441 |  12.09 KB |
| EncryptDirA256Gcm | 3.467 μs | 0.1920 μs | 0.0105 μs | 0.0305 |   2.18 KB |
| DecryptDirA256Gcm | 3.407 μs | 0.4826 μs | 0.0265 μs | 0.0305 |   1.62 KB |
