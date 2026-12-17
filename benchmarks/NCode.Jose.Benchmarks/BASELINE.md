# Benchmark Baseline

The results of every benchmark of this project from one run:

- Machine: AMD Ryzen 7 9800X3D 4.70GHz, 1 CPU, 16 logical and 8 physical cores, Windows 11 (10.0.28000.3784/26H1/2026Update)
- Runtime: .NET 10.0.16 (10.0.16, 10.0.1626.57010), X64 RyuJIT x86-64-v4, built with the .NET SDK 10.0.405
- Job: BenchmarkDotNet's ShortRun, one launch per benchmark with three warmup and three measured iterations
- Command: `dotnet run --configuration Release --project benchmarks/NCode.Jose.Benchmarks -- --job short`
- Date: 2026-12-16

A short job's error is wide: compare another run with these numbers only when it comes from the same machine
and job, and read a difference within the error as noise. Each table's header repeats the machine and runtime.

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
| **Sign**              | **ES256**     | **805.149 μs** | **169.4374 μs** |  **9.2874 μs** |     **817 B** |
| Verify            | ES256     | 611.457 μs |  50.8929 μs |  2.7896 μs |    1065 B |
| ExportPrivateKey  | ES256     | 611.882 μs |  15.7488 μs |  0.8632 μs |     537 B |
| ExportPublicKey   | ES256     | 447.695 μs |  95.9095 μs |  5.2571 μs |     776 B |
| SignWithHeldKey   | ES256     | 124.624 μs |   2.3852 μs |  0.1307 μs |      64 B |
| VerifyWithHeldKey | ES256     | 100.085 μs |   5.4732 μs |  0.3000 μs |     120 B |
| **Sign**              | **ML-DSA-65** | **563.885 μs** | **186.0779 μs** | **10.1996 μs** |     **416 B** |
| Verify            | ML-DSA-65 | 132.910 μs |   6.8103 μs |  0.3733 μs |      72 B |
| ExportPrivateKey  | ML-DSA-65 | 160.033 μs |   6.8202 μs |  0.3738 μs |     416 B |
| ExportPublicKey   | ML-DSA-65 |  88.298 μs |   4.4419 μs |  0.2435 μs |      72 B |
| SignWithHeldKey   | ML-DSA-65 | 405.444 μs | 142.2013 μs |  7.7945 μs |         - |
| VerifyWithHeldKey | ML-DSA-65 |  44.028 μs |   1.6853 μs |  0.0924 μs |         - |
| **Sign**              | **RS256**     | **769.852 μs** |  **22.4041 μs** |  **1.2280 μs** |    **1712 B** |
| Verify            | RS256     |  17.959 μs |   1.9017 μs |  0.1042 μs |     512 B |
| ExportPrivateKey  | RS256     | 470.483 μs | 150.9099 μs |  8.2719 μs |    1656 B |
| ExportPublicKey   | RS256     |   8.601 μs |   0.7894 μs |  0.0433 μs |     456 B |
| SignWithHeldKey   | RS256     | 299.719 μs |  10.6968 μs |  0.5863 μs |      56 B |
| VerifyWithHeldKey | RS256     |   9.190 μs |   0.3988 μs |  0.0219 μs |      56 B |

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
| Sign   | 811.4 μs | 15.29 μs | 0.84 μs |  12.31 KB |
| Verify | 618.0 μs | 44.19 μs | 2.42 μs |   6.67 KB |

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
| CheckSign  |  0.0345 ns | 0.0605 ns | 0.0033 ns |         - |
| RecordSign | 17.6989 ns | 0.5483 ns | 0.0301 ns |         - |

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
| Method  | Algorithm    | Mean       | Error      | StdDev    | Gen0   | Allocated |
|-------- |------------- |-----------:|-----------:|----------:|-------:|----------:|
| **Encrypt** | **A256GCMKW**    |   **4.945 μs** |  **0.6093 μs** | **0.0334 μs** | **0.0458** |    **2.8 KB** |
| Decrypt | A256GCMKW    |   4.949 μs |  0.5826 μs | 0.0319 μs | 0.0381 |   2.08 KB |
| **Encrypt** | **RSA-OAEP-256** |  **20.752 μs** |  **0.9369 μs** | **0.0514 μs** | **0.0610** |    **3.4 KB** |
| Decrypt | RSA-OAEP-256 | 768.654 μs | 13.1669 μs | 0.7217 μs |      - |   3.24 KB |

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
| Parse  | 1.306 μs | 0.0766 μs | 0.0042 μs | 0.0534 |   2.65 KB |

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
| Method | Algorithm | Mean       | Error       | StdDev     | Gen0   | Gen1   | Gen2   | Allocated |
|------- |---------- |-----------:|------------:|-----------:|-------:|-------:|-------:|----------:|
| **Sign**   | **Ed25519**   | **660.847 μs** |  **17.6548 μs** |  **0.9677 μs** |      **-** |      **-** |      **-** |   **1.81 KB** |
| Verify | Ed25519   | 580.937 μs |  18.9239 μs |  1.0373 μs |      - |      - |      - |   1.36 KB |
| **Sign**   | **ES256**     | **816.689 μs** |  **83.9073 μs** |  **4.5992 μs** |      **-** |      **-** |      **-** |   **2.27 KB** |
| Verify | ES256     | 617.894 μs | 115.7664 μs |  6.3455 μs |      - |      - |      - |   2.28 KB |
| **Sign**   | **HS256**     |   **2.269 μs** |   **1.0419 μs** |  **0.0571 μs** | **0.0229** |      **-** |      **-** |   **1.46 KB** |
| Verify | HS256     |   2.337 μs |   0.1267 μs |  0.0069 μs | 0.0267 |      - |      - |   1.38 KB |
| **Sign**   | **ML-DSA-65** | **577.834 μs** | **358.9865 μs** | **19.6773 μs** | **1.9531** | **1.9531** | **1.9531** |  **27.56 KB** |
| Verify | ML-DSA-65 | 134.262 μs |   3.2763 μs |  0.1796 μs |      - |      - |      - |   1.33 KB |
| **Sign**   | **RS256**     | **768.630 μs** |  **49.1060 μs** |  **2.6917 μs** |      **-** |      **-** |      **-** |   **4.14 KB** |
| Verify | RS256     |  19.066 μs |   4.9864 μs |  0.2733 μs | 0.0305 |      - |      - |   1.72 KB |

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
| Issue                  |   817.7 μs | 115.92 μs |  6.35 μs |   3.41 KB |
| Validate               |   627.5 μs | 137.67 μs |  7.55 μs |   4.04 KB |
| ValidateCachedKeySet   |   626.5 μs |  39.03 μs |  2.14 μs |   4.22 KB |
| ValidateUncachedKeySet | 2,962.5 μs | 406.73 μs | 22.29 μs |  20.04 KB |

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
| Method  | Mean       | Error     | StdDev   | Allocated |
|-------- |-----------:|----------:|---------:|----------:|
| Issue   |   828.5 μs |  72.53 μs |  3.98 μs |   9.52 KB |
| Present |   832.3 μs |  89.25 μs |  4.89 μs |  16.09 KB |
| Verify  | 3,620.8 μs | 301.73 μs | 16.54 μs |  29.17 KB |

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
| SignHs256         | 2.255 μs | 0.4825 μs | 0.0264 μs | 0.0229 |   1.46 KB |
| VerifyHs256       | 2.379 μs | 0.4994 μs | 0.0274 μs | 0.0267 |   1.38 KB |
| ValidateHs256Jwt  | 3.030 μs | 0.0375 μs | 0.0021 μs | 0.0420 |   2.13 KB |
| EncodeCoseMac0    | 2.250 μs | 0.2811 μs | 0.0154 μs | 0.2327 |  11.59 KB |
| VerifyCoseMac0    | 2.377 μs | 0.0727 μs | 0.0040 μs | 0.1183 |   5.81 KB |
| ValidateCwtMac0   | 3.420 μs | 0.4654 μs | 0.0255 μs | 0.2441 |  12.09 KB |
| EncryptDirA256Gcm | 3.522 μs | 0.4648 μs | 0.0255 μs | 0.0305 |   2.21 KB |
| DecryptDirA256Gcm | 3.391 μs | 0.1871 μs | 0.0103 μs | 0.0305 |   1.62 KB |
