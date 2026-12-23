<div align="center">

# xxh2

**Blazing-fast XXH32 & XXH64 hashing in pure Go — bit-exact with the xxHash spec, zero runtime dependencies, zero allocations on hot paths.**

[![Go Report Card](https://goreportcard.com/badge/github.com/shengyanli1982/xxh2)](https://goreportcard.com/report/github.com/shengyanli1982/xxh2)
[![Build Status](https://github.com/shengyanli1982/xxh2/actions/workflows/ci.yml/badge.svg)](https://github.com/shengyanli1982/xxh2/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/shengyanli1982/xxh2.svg)](https://pkg.go.dev/github.com/shengyanli1982/xxh2)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/shengyanli1982/xxh2)

</div>

## Features

- **Bit-exact with the xxHash spec** — output matches the [Cyan4973/xxHash](https://github.com/Cyan4973/xxHash) reference implementation (spec v0.2.0) bit for bit, guarded by the official sanity vectors, golden full-length sweeps, randomized chunking property tests, and native fuzzing.
- **Zero dependencies** — no third-party imports at runtime. XXH32 and XXH64 live in a single package: no sub-packages, no platform branches.
- **Zero-allocation hot paths** — every one-shot function and every `Digest` hot-path method is allocation-free, pinned by a 28-subtest `testing.AllocsPerRun` guard plus a CI benchmark gate that fails on any non-zero `B/op` or `allocs/op`.
- **Four API surfaces** — one-shot functions, streaming `Digest32`/`Digest64` (implementing `hash.Hash32`/`hash.Hash64` and `io.Writer`), zero-copy `String` variants (no string→[]byte conversion allocation), and seeded variants of all of the above.
- **State serialization** — `MarshalBinary`/`UnmarshalBinary` for both algorithms in a fixed little-endian format. A snapshot taken mid-computation restores bit-exactly across GOARCH boundaries, enabling cross-process and cross-architecture resume.
- **Goroutine-safe read-only methods** — `Sum`/`Sum32`/`Sum64`/`Size`/`BlockSize`/`MarshalBinary` never mutate state and are safe to call concurrently from multiple goroutines on the same instance (pinned by `-race` tests). Write methods require caller-side synchronization.
- **No assembly** — pure Go, verified across the 386 / amd64 / arm (GOARM=5,7) / arm64 CI matrix (native + qemu-user).

## Requirements

- Go 1.26 or later (module declares `go 1.26`; CI tests Go 1.26 through stable).

## Quick Start

Install:

```sh
go get github.com/shengyanli1982/xxh2
```

One-shot hashing:

```go
sum := xxh2.Sum64([]byte("xxh2"))
fmt.Printf("%016x\n", sum) // 1fb77e29ff48777f
```

Zero-copy string hashing with a custom seed (bit-identical to the `[]byte` variant, no conversion allocation):

```go
sum := xxh2.Sum32StringSeed("xxh2", 42)
fmt.Printf("%08x\n", sum) // 548384eb
```

Streaming (incremental) hashing — any chunking sequence yields the same result as the one-shot call:

```go
d := xxh2.New64() // ready to use right after construction
d.Write([]byte("xx"))
d.Write([]byte("h2"))
fmt.Printf("%016x\n", d.Sum64()) // 1fb77e29ff48777f (Sum64 does not modify state — you can keep writing afterwards)
```

Serialize and restore — `UnmarshalBinary` returns an instance to the ready state, and resuming produces the same digest as uninterrupted computation:

```go
src := xxh2.New64()
src.Write([]byte("Hello, "))
snapshot, _ := src.MarshalBinary() // read-only snapshot; error is always nil

var restored xxh2.Digest64         // the zero value becomes ready once restored from a valid snapshot
restored.UnmarshalBinary(snapshot) // invalid data returns a sentinel error (the library's only error path)
restored.Write([]byte("xxh2"))
fmt.Printf("%016x\n", restored.Sum64()) // 06dcc97c5c54cded == hashing "Hello, xxh2" in one pass
```

Invalid data makes `UnmarshalBinary` fail with one of three exported sentinel errors — `ErrSnapshotMagic` (not a snapshot of this library's algorithm: wrong magic header, cross-algorithm misuse, or foreign data), `ErrSnapshotLength` (truncated or wrong total length), or `ErrBufferCount` (corrupt buffer-count field) — distinguishable with `errors.Is`. This is the library's only error path: `Write`/`WriteString` always return `(len, nil)` and `MarshalBinary` always returns `(snapshot, nil)`. Failed restores never panic and never pollute the receiver's state.

```go
err := restored.UnmarshalBinary(data)
if errors.Is(err, xxh2.ErrSnapshotMagic) { /* not an XXH64 snapshot at all */ }
```

Fully runnable examples: [example_test.go](example_test.go) (verify with `go test -run Example -v ./...`).

## Performance

All numbers below come from same-window A/B benchmarks against pinned competitor versions on a single machine — **Apple M1 Max (64 GB), macOS 15.7.7, darwin/arm64, go1.26.11, collected 2026-12-22**.

Methodology: this library and each competitor are measured alternately inside the same `go test -bench` process. Settings: 2 rounds × `-count=5` (10 MB tiers: `-count=10`) × `-benchtime=2s` × `-benchmem`; all verdicts use medians. Competitors are pinned to [cespare/xxhash](https://github.com/cespare/xxhash) **v2.3.0** (XXH64 side) and [felixbuenemann/xxhash32](https://github.com/felixbuenemann/xxhash32) **@ `1c040d7`** (XXH32 side). Each competitor is measured in two builds: its default **arm64 assembly** path and its **purego** (pure Go) path. Verdict rule: Δ = (xxh2 − competitor) / competitor, so a positive Δ means xxh2 is faster. Thresholds: Δ ≥ +0.5% = faster; |Δ| < 0.5% = tie (noise band, reported as-is, never dressed up as a win); below the band = slower (recorded as-is).

**Scope discipline: these are local darwin/arm64 measurements only. Nothing is extrapolated to amd64/386/arm (not measured — declared gap), and shortfalls against the competitors' assembly paths are recorded as-is.** Full verdict tables, raw data, and gap annotations: [docs/design/xxh2-competitive-benchmark.md](docs/design/xxh2-competitive-benchmark.md) (§11.3, §11.7).

### Throughput overview (large inputs, GB/s median)

| API surface                        |  4 KB |  1 MB | 10 MB |
| ---------------------------------- | ----: | ----: | ----: |
| XXH64 one-shot (`Sum64`)           | 14.31 | 14.61 | 14.07 |
| XXH64 streaming (`Digest64.Write`) | 14.39 | 14.52 | 14.07 |
| XXH32 one-shot (`Sum32`)           |  7.34 |  7.31 |  7.21 |
| XXH32 streaming (`Digest32.Write`) |  7.34 |  7.33 |  7.22 |

The zero-copy `String` surfaces land in the same band (XXH64: 14.15–14.61 GB/s; XXH32: 7.21–7.33 GB/s). Every measured combination — all length tiers from 0 B to 10 MB × all API surfaces — reports **0 B/op and 0 allocs/op**.

### XXH64 vs cespare/xxhash v2.3.0 (GB/s median, darwin/arm64)

| Surface / size    |  xxh2 | cespare purego | Δ vs purego | cespare asm (arm64) | Δ vs asm |
| ----------------- | ----: | -------------: | ----------: | ------------------: | -------: |
| one-shot / 4 KB   | 14.31 |          14.26 | +0.3% (tie) |               14.56 |    -1.7% |
| one-shot / 1 MB   | 14.61 |          14.46 |   **+1.0%** |               14.57 |    +0.3% |
| one-shot / 10 MB  | 14.07 |          14.13 | -0.4% (tie) |               14.15 |    -0.6% |
| String / 4 KB     | 14.34 |          14.32 | +0.1% (tie) |               14.58 |    -1.6% |
| String / 1 MB     | 14.61 |          14.48 |   **+0.9%** |               14.58 |    +0.2% |
| String / 10 MB    | 14.15 |          14.12 | +0.2% (tie) |               14.16 |    -0.1% |
| streaming / 4 KB  | 14.39 |          14.25 |   **+1.0%** |               14.44 |    -0.3% |
| streaming / 1 MB  | 14.52 |          14.39 |   **+0.9%** |               14.56 |    -0.3% |
| streaming / 10 MB | 14.07 |          14.11 | -0.3% (tie) |               14.18 |    -0.8% |

### XXH32 vs felixbuenemann/xxhash32 @ 1c040d7 (GB/s median, darwin/arm64)

| Surface / size    | xxh2 | felix purego | Δ vs purego | felix asm (arm64) | Δ vs asm |
| ----------------- | ---: | -----------: | ----------: | ----------------: | -------: |
| one-shot / 4 KB   | 7.34 |         7.34 | +0.0% (tie) |              7.34 |    +0.0% |
| one-shot / 1 MB   | 7.31 |         7.32 | -0.1% (tie) |              7.30 |    +0.2% |
| one-shot / 10 MB  | 7.21 |         7.19 | +0.3% (tie) |              7.21 |    +0.1% |
| String / 4 KB     | 7.33 |         7.34 | -0.0% (tie) |              7.36 |    -0.4% |
| String / 1 MB     | 7.31 |         7.31 | +0.0% (tie) |              7.32 |    -0.1% |
| String / 10 MB    | 7.21 |         7.21 | +0.1% (tie) |              7.22 |    -0.1% |
| streaming / 4 KB  | 7.34 |         7.33 | +0.2% (tie) |              7.33 |    +0.2% |
| streaming / 1 MB  | 7.33 |         7.32 | +0.0% (tie) |              7.32 |    +0.1% |
| streaming / 10 MB | 7.22 |         7.21 | +0.1% (tie) |              7.26 |    -0.5% |

### Verdict summary (final measurement round, 2026-12-22)

- **Large-input throughput (4 KB / 1 MB / 10 MB × one-shot / String / streaming × both algorithms, 18 gated items): zero FAILs** — 4 items faster than the competitors' purego paths (+0.9% ~ +1.0%), 14 items tie within the noise band; the zero-FAIL result is re-confirmed in the final round.
- **Short inputs (4 / 16 / 32 / 256 B × one-shot / String / streaming × both algorithms, 24 gated items): 12 faster than both competitor paths, 2 ties, 10 slower.** Short-input wins include XXH32 one-shot at 4 B (2.49 ns: +21.3% vs felix purego, +60.1% vs felix assembly) and XXH64 streaming at 32 B (+18.0% vs purego, +26.8% vs assembly).
- **Shortfall residuals, as-is**: 6 of the 10 slower items trail **only** the competitors' arm64 assembly paths (-3.9% ~ -54.7%; e.g., XXH64 `Sum64String` at 16 B vs cespare assembly) — a structural pure-Go vs hand-tuned assembly gap that xxh2 accepts by design (no assembly, ever). The remaining 4 items also trail the purego paths by -0.7% ~ -2.9% (e.g., XXH64 one-shot at 32 B: 7.00 ns vs 6.80 ns, -2.9%), assessed as layout-level residuals after two pure-Go optimization rounds.
- **Allocations: PASS** — 0 B/op and 0 allocs/op on every surface in every measurement round (280 + 280 + 224 measured entries).
- **amd64 / 386 / arm comparisons: not measured** (no native machines / qemu for benchmarking — declared gap; arm64 conclusions are never extrapolated to other platforms).

### Trade-offs at a glance

**xxh2 wins on API surface (usability superset, verdict PASS):**

- Both XXH32 **and** XXH64 in one library — cespare/xxhash is XXH64-only, felixbuenemann/xxhash32 is XXH32-only.
- One-shot seeded hashing via package-level functions (`Sum64Seed`, `Sum32StringSeed`, …) — both competitors force a `Digest` (New→Write→Sum) for any seeded one-shot.
- Dual-algorithm state serialization (`MarshalBinary`/`UnmarshalBinary`), zero-copy `String` variants on every surface, and in-place `ResetWithSeed` — no single competitor offers this complete combination (each individual capability exists upstream; the combination does not).
- Pure Go with zero runtime dependencies: no assembly, no platform branches, one code path across 386/amd64/arm/arm64.

**The competitors win on hand-tuned assembly (the trade xxh2 accepts by design):**

- On 6 short-input items their arm64 assembly paths beat both pure-Go paths measured here — xxh2 and the competitors' own **purego** builds (down to -54.7% on XXH64 `Sum64String` at 16 B vs cespare assembly). If squeezing those items matters more than API surface and pure-Go portability, pick the assembly-backed library. If you compare pure Go against pure Go, xxh2 is faster or at parity on every large-input item versus the **purego** paths, and faster than both paths on 12 of 24 short-input items.

**Honest parity (recorded, not dressed up):**

- Mandatory concept count is **5 : 5 : 5** across all three libraries — the design goal "fewer concepts than every competitor" was **not met** and is recorded as FAIL (the zero-value trap is structurally identical in all three; xxh2 merely documents it as a first-screen warning).
- Correctness coverage is at parity; allocation behavior is identical (zero everywhere, all rounds).

## API

Twelve top-level functions:

| Category                   | Functions                                                                                               |
| -------------------------- | ------------------------------------------------------------------------------------------------------- |
| One-shot (8)               | `Sum32` `Sum64` `Sum32String` `Sum64String` `Sum32Seed` `Sum64Seed` `Sum32StringSeed` `Sum64StringSeed` |
| Streaming constructors (4) | `New32` `New32WithSeed` `New64` `New64WithSeed`                                                         |

Exported error values and constants:

| Category                                                                       | Symbols                                                                                                              |
| ------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| Sentinel errors (returned by `UnmarshalBinary`, the library's only error path) | `ErrSnapshotMagic` `ErrSnapshotLength` `ErrBufferCount`                                                              |
| Snapshot size bounds                                                           | `MaxSnapshotLen32` (= 48) `MaxSnapshotLen64` (= 80) — use to preallocate buffers or size fixed storage for snapshots |

`Digest32` / `Digest64` methods (10 each):

| Category                   | Methods                                                  |
| -------------------------- | -------------------------------------------------------- |
| Write                      | `Write` `WriteString`                                    |
| Read-only (goroutine-safe) | `Sum` `Sum32`/`Sum64` `Size` `BlockSize` `MarshalBinary` |
| Lifecycle                  | `Reset` `ResetWithSeed` `UnmarshalBinary`                |

`Digest32`/`Digest64` implement `hash.Hash32`/`hash.Hash64`, `io.Writer`, `io.StringWriter`, and `encoding.BinaryMarshaler`/`BinaryUnmarshaler` (pinned by compile-time assertions). Full contracts: [pkg.go.dev reference](https://pkg.go.dev/github.com/shengyanli1982/xxh2).

## Usage Discipline

Three warnings (carried on the first screen of the package godoc, which is written in Chinese):

1. **The zero value is not usable.** Writing to a zero-value `Digest32`/`Digest64` silently produces wrong results — no panic, no error. Exactly three ready paths exist: construct via `New32`/`New64`/`New32WithSeed`/`New64WithSeed`; call `Reset`/`ResetWithSeed` on the zero value; or restore from a valid snapshot via `UnmarshalBinary`. Examples and production code must always go through a ready path.
2. **Concurrency rules.** Write methods (`Write`, `WriteString`, `Reset`, `ResetWithSeed`, `UnmarshalBinary`) are not concurrency-safe: never call write methods concurrently, or a write method together with any other method, on the same instance. Read-only methods (`Sum`, `Sum32`, `Sum64`, `Size`, `BlockSize`, `MarshalBinary`) never mutate state — concurrent read-only calls from multiple goroutines on the same instance are safe (pinned by `-race` tests). For concurrent writing, use caller-side locking or one instance per goroutine; the library itself never holds a mutex.
3. **Not cryptographic.** xxHash is a non-cryptographic hash with zero resistance to collision attacks. Never use it for password storage, signatures, tamper protection, or any other adversarial setting.

One caller-side rule: the hash output domain includes 0 (a hash value of 0 is a legitimate result) — never use 0 as an "empty / released" sentinel.

## Testing

```sh
go test ./...                                              # full suite: sanity vectors, golden sweeps, property, contract, alloc & inline guards
go test -race ./...                                        # race detector (read-only concurrency contract)
go test -cover ./...                                       # coverage
go test -run '^$' -bench . -benchmem ./...                 # benchmarks
go test -run '^$' -fuzz FuzzStreamEqualsOneShot -fuzztime 60s .   # native fuzzing (stream == one-shot differential)
go test -run Example -v ./...                              # runnable examples
```

CI (GitHub Actions) runs three jobs on every push/PR:

- **native** — Go 1.26 and stable × GOARCH amd64/386 (CGO disabled): vet, full test suite (including inline and zero-alloc guards), plus `-race` and a zero-allocation benchmark gate (any non-zero `B/op`/`allocs/op` line fails the build) on amd64.
- **qemu** — arm (GOARM=5 and 7) and arm64 test binaries executed under qemu-user-static for cross-architecture correctness.
- **fuzz** — `FuzzStreamEqualsOneShot` for 60 s on stable.

## Learn More

- [pkg.go.dev reference](https://pkg.go.dev/github.com/shengyanli1982/xxh2) — full API contracts and godoc (written in Chinese).
- [example_test.go](example_test.go) — runnable examples covering all four API surfaces.

## License

[MIT](./LICENSE) — Copyright (c) 2026 shengyanli1982

## Acknowledgements

The algorithm specification comes from [Cyan4973/xxHash](https://github.com/Cyan4973/xxHash) (library licensed BSD-2). xxh2 is an independent implementation written against xxHash spec v0.2.0; no code was copied from the reference implementation.
