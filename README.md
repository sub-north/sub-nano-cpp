# Sub Nano C++
![Sub Nano: black, deep purple, and metallic silver](docs/sub-nano-banner.svg)

**Beyond language. Driven by evidence.**

> There is nothing new under the sun.

Ecclesiastes 1:9 (attributed to Qoheleth, the Teacher).

Part of the Sub Nano family: [Rust](https://github.com/sub-north/sub-nano-rust) | [CPP](https://github.com/sub-north/sub-nano-cpp) | [Ultra](https://github.com/sub-north/sub-nano-ultra). Each repository can be used independently.

This standalone implementation does not require Sub Nano Rust or Sub Nano Ultra. The verified scope is the six-function Windows x86-64 PE fixture. This is an independent experiment inspired by NVIDIA Nanolize, not an NVIDIA product.

Sub Nano C++ is a standalone, standard-library-only C++20 reconstruction of the first verified x86-64 PE decompilation path from Zword's SubNano work. It reads a Windows x86-64 PE image, resolves an exported function, and decodes it into C pseudocode.

This repository contains the C++ implementation and the fixture, gate, and raw evidence for that verified slice. It is not a full build or replacement for Zword.

## Repository layout

```text
.
├── LICENSE
├── README.md
├── .gitignore
├── src/
│   ├── decompiler.hpp
│   ├── decompiler.cpp
│   └── subnano-cpp.cpp
└── benchmarks/
    ├── fixture.c
    ├── gate.py
    ├── README.md
    ├── gate-ultra-result.json
    └── benchmark.png
```

## Build

Run from an x64 Visual Studio Developer Command Prompt with MSVC installed:

```bat
cl /nologo /O2 /MT /EHsc /std:c++20 src\decompiler.cpp src\subnano-cpp.cpp
```

With no `/Fe` option, MSVC names the executable after the first source file (`decompiler.exe`). To produce the `sub-nano-cpp.exe` name used below, add `/Fe:sub-nano-cpp.exe` (or rename the output):

```bat
cl /nologo /O2 /MT /EHsc /std:c++20 /Fe:sub-nano-cpp.exe src\decompiler.cpp src\subnano-cpp.cpp
```

The build uses the static MSVC runtime (`/MT`) and no third-party dependencies.

## Usage

```bat
sub-nano-cpp.exe decompile <PE> <FUNCTION> --text
```

The command emits plain C pseudocode (with or without `--text`). Page with
`--offset LINES` and `--max-bytes N` (default 262144, range 1–1048576).
An oversized first line is returned whole. Limit the input size with
`--max-input-bytes N` (default 32 GiB). Unknown options, repeats and
unsupported output modes are rejected. The gate's `--store`, `--budget-ms`
and `--no-pdb` are accepted for compatibility only: there is no persistent
index, PDB access or budget scheduler here.

Run `python tests/native_gate.py` with Pillow installed. Windows uses MSVC
and the six original sample exports. Linux uses GNU x86-64 GCC and binutils
with PE support to build a separate test DLL, invoke this CLI and recompile
its output. See `evidence/` for raw output and its PNG summary. Neither check
runs the upstream Rust binary. For actual Windows donor comparisons supply
`--zword` explicitly as below.

### Inspect archives and object headers

`subnano-cpp inspect example.zip --offset 0 --limit 100` emits JSON listing
compressed and original sizes, directory flags, header offsets, compression
method and declared CRC. This read-only path does not inflate entries, verify
their contents or extract files. Supports single-disk ZIP32 with ASCII or
flagged UTF-8 member names; no ZIP64 or legacy name encodings. The page
limit is 1000. For GNU, BSD and MSVC static archives, use
`subnano-cpp inspect example.a` or `subnano-cpp inspect example.lib`.
The native reader lists file offsets, member sizes, object roles and short
import declarations. It never follows thin-archive paths.

For little-endian x86-64, i386 and AArch64 ELF inputs, the inspect command
pages load segments and reports an entry address when present. This is
metadata only. The relocatable note describes upstream layout behaviour;
the C++ tool does not perform that layout or decompile ELF files.
Little-endian 64-bit Mach-O objects also support segment listing on
x86-64 and ARM64. This does not cover fat files or executables.

### Catalog XA sector metadata

`subnano-cpp inspect-xa-audio example.xa` reads one saved XA extent
composed of 2336-byte sector bodies. It lists per-channel status and frame
counts, never decodes audio or writes files. The CLI distinguishes
unsupported coding, repeated channels, padding and invalid subheaders.

The Windows CI job additionally checks a public Zword **v0.2.3** release
after validating its published SHA-256 and GitHub provenance. This is
not the imported development snapshot. Inspect the CI logs and artifacts
for the exact revision, compared samples, errors and elapsed times. No
release download is required to build or use the C++ CLI.

See [the parity ledger](docs/PARITY.md) for missing surfaces.

## Verification

`benchmarks/gate.py` is the Windows x86-64 PE recompile-and-compare gate. For each of the six exported functions in `benchmarks/fixture.c` (`zAdd`, `zMix`, `zSumTo`, `zLoop`, `zSwitch`, `zStore`) it:

1. compiles the fixture to an x86-64 PE DLL with MSVC `/O2`;
2. runs the decompiler under test on the exported function;
3. recompiles the resulting pseudocode as C with MSVC `/Od`;
4. calls the original and recompiled functions with the same deterministic inputs;
5. compares return values and memory writes.

The raw result from the published run is in [`benchmarks/gate-ultra-result.json`](benchmarks/gate-ultra-result.json).

- **Gate result:** `"passed": true`.
- **Behavior:** 6/6 fixture functions pass for **Original Zword**, **SubNano Rust**, and **SubNano C++** (as well as SubNano Ultra); `"SubNano C++__passed": true`.
- **Text comparison:** `"SubNano C++": false` under `texts_identical`. The pseudocode is not byte-for-byte identical to Original Zword's output; the gate checks behavior after recompilation, not textual identity.

## Benchmark results

The medians below are taken from `summary.*.total` and `binaries.*.size_bytes` in `benchmarks/gate-ultra-result.json`. The gate measures each decompiler invocation in a Windows Job Object pinned to one CPU core (`affinity: 1`), after one warmup and across five measured trials per function.

| Implementation | Median total wall (s) | Median total CPU (s) | Peak job memory (MiB) | Binary size (bytes) |
| --- | ---: | ---: | ---: | ---: |
| Original Zword | 0.5888998999944306 | 0.40625 | 5.171875 | 39,587,840 |
| SubNano Rust | 0.0938783000165131 | 0.0625 | 2.59765625 | 474,624 |
| **SubNano C++** | **0.0890717000074801** | **0.0625** | **3.02734375** | **326,656** |
| SubNano Ultra | 0.0886778999993112 | 0.0625 | 3.41796875 | 774,656 |

In rounded terms, SubNano C++ totals **~0.089 s wall**, **~0.063 s CPU**, **~3.03 MiB peak job memory**, and a **~327 KB binary**, versus Original Zword at **~0.589 s**, **~0.406 s**, **~5.17 MiB**, and **~39.6 MB**.

Total wall and CPU times are sums of the per-function medians; peak job memory is the maximum per-function peak. Raw evidence: [`benchmarks/gate-ultra-result.json`](benchmarks/gate-ultra-result.json).

![SubNano Rust, C++, and Ultra benchmark plot](benchmarks/benchmark.png)

*Plot of the SubNano Rust, C++, and Ultra builds from the same benchmark run.*

### Reproducing the gate

Run from the repository root on Windows with Visual Studio C++ build tools, Python with `pywin32`, and an Original Zword binary available:

```powershell
python benchmarks/gate.py `
  --zword <path-to-original-zword.exe> `
  --implementation "SubNano C++=<path-to-sub-nano-cpp.exe>" `
  --repeats 5 `
  --out .tmp/gate-cpp
```

See [`benchmarks/README.md`](benchmarks/README.md) for gate details.

## Limits

- This is the **first x86-64 PE slice**, verified on the six fixture functions above. It is not full Zword parity and makes no claim of general decompilation correctness beyond this gate.
- The verified behavior is for exported x86-64 PE functions in the recompile-and-compare harness. Other architectures, file formats, and upstream Zword replay corpora are out of scope for this repository.
- The emitted pseudocode differs textually from Original Zword. The gate establishes behavioral equivalence under recompilation for the fixture vectors, not identical output text.
- The benchmark figures are from the recorded run in `benchmarks/gate-ultra-result.json`; timings vary by host.

## License and attribution

Licensed under the Apache License 2.0. `LICENSE` is copied verbatim from Zword. SubNano C++ is derived from the Zword project's SubNano work; attribution is given to the Zword project and its contributors.
