# Windows x86-64 PE recompile-and-compare gate

`gate.py` is the Windows-native x86-64 PE gate for SubNano, adapted from Zword's `benchmarks/windows-x64-pe` directory. It checks a decompiler on the self-contained fixture in `fixture.c`:

1. compile `fixture.c` to a PE DLL with MSVC (`/O2`);
2. ask the decompiler binary to decompile each exported function (`--text`);
3. recompile that pseudocode with MSVC (`/Od`);
4. call the original and recompiled functions on the same deterministic input vectors and compare return values and memory writes;
5. when `--implementation LABEL=PATH` (or `--candidate`) is supplied, run steps 2-4 for each candidate too, compare its texts, and measure the binaries with Windows Job Objects on one pinned CPU core (wall time, CPU time including children, peak committed memory).

The upstream Zword `benchmarks/replay/native-replay` harness needs Linux/WSL, clang/lld, and its pinned eight-binary corpus. This gate is the first runnable x86-64 PE slice on the Windows host; that corpus and the upstream Linux gate remain the reference for later full-parity qualification.

## Run

Requirements: Windows, Visual Studio C++ build tools (located through `vswhere.exe`), Python with `pywin32`, and an Original Zword binary for the baseline. The `--zword` default in `gate.py` points to the author's local path, so pass `--zword` explicitly on another machine.

From the repository root:

```powershell
python benchmarks/gate.py `
  --zword <path-to-original-zword.exe> `
  --implementation "SubNano C++=<path-to-subnano-cpp.exe>" `
  --repeats 5 `
  --out .tmp/gate-cpp
```

For a single candidate, `--candidate <path>` may be used instead of `--implementation`. Repeat `--implementation "Label=<path>"` for multiple candidates and optionally set `--original-label "Original Zword"`. The report is written to `<out>/result.json`; the gate exits `0` only when behavior and the wall/CPU/memory regression thresholds pass.

The stores are created under `%USERPROFILE%\zword` and removed after each run. The recorded raw run is in `gate-ultra-result.json`.
