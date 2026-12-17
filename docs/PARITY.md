# C++ parity ledger

The donor is **Zword**, not the Nanolize Python repository. The source pin
`4d673c9e62317a427e9fc52c3e2df7061a020b94` comes from the retained source
snapshot's build-commit.txt (import `040294e8375aab4d4be514089206d5dd5930eb51`).
The import's provenance should not be confused with an independently retrieved
upstream commit. The import is not bundled here.

The inventory derives commands from src/main.rs, enum Command (including
explicit command-name overrides), not README keyword counts. Regenerate
with `python tests/donor_inventory.py DONOR docs/donor-inventory.json`
using an unmodified imported archive extracted with its original line endings.

| Surface | Status |
| --- | --- |
| CLI | 154 top-level variants, **0 complete**, three implemented in part, 151 absent |
| Runtime | Standalone C++20, no runtime upstream subprocess |
| Partial implementation | Named export, x86-64 PE32+, basic integer operations, C-text emission; ZIP32 and static archive directory inspection |
| CLI controls | Line offset, whole-line byte budget, input cap; no PDB, persistent store or budget scheduler |
| Unimplemented outputs | JSON, instruction evidence, source annotations, address lookup, paging metadata |
| Other inputs | ELF header and segment listing plus little-endian Mach-O 64-bit objects; no general Mach-O, managed bytecode, firmware or general archive support (no ZIP64, legacy filename encodings, or general extraction) |
| Other backends | No other donor architecture, MCP, emulator, side databases, or auxiliary executables |
| Verification | See native CI artifacts for the tested revision. No inference beyond those tests. |
| Actual upstream branch coverage / performance | Unknown; not inferred from source volume or fixture checks |

The line paging contract follows onecall.rs (always include the first line)
and decomp_store.rs (offset equal to line count allowed, past the end
rejected). For a local donor check on the imported snapshot, with the pinned
Rust toolchain and dependencies available, run from the **donor directory**:

    cargo test --locked --lib onecall::tests::cut_text_names_the_next_call_and_attachments_share_a_budget -- --exact
    cargo build --locked --release --bin zword

Confirm that one matching test ran, not just exit code zero. Compare the built
binary against the candidate using the Windows command in README. The original
six samples are not an upstream test corpus. No claim of whole-repository
equivalence, speedup, or exact pseudocode is made here.


To run the archive checks against the retained fixture bytes:

    python tests/static_archive.py PATH_TO_CLI DONOR/tests/fixtures/relocatable

This ports the assertions in Zword's
`ar_archives_list_members_and_import_libraries_list_imports` to the public
C++ CLI. It does not run the Rust test suite. Source: Zword contributors
(Apache-2.0), src/ar_archive.rs, src/coff_obj.rs and
tests/relocatable_objects.rs. The native C++ reader is an adaptation.


The native `inspect-xa-audio` catalog ports the single-file sector
classification, channel ordering, padding, mixed coding, terminal reuse
and byte/count limits from src/xa_audio.rs. It is not the decoder.
Malformed data returns the donor's JSON error shape. OS errors, CLI parser
details and file-change races have not been exhaustively compared. The
command remains marked partial until the pinned executable gate is available.
Optional read-only donor checks:

    python tests/elf_donor.py PATH_TO_CLI DONOR
    python tests/macho_donor.py PATH_TO_CLI DONOR

Both need unmodified original fixture files. ELF uses GNU readelf.

### Release boundary (public main versus experimental branch)

Baseline public main `bf842ce606a726c84e63bde2c8265f939e6c9476` runs only its
limited native `decompile` frontend. It does not launch stock Zword or
another Sub Nano binary. The parity branch also has no runtime fallback:
supported cases run natively; unsupported cases fail or remain behind a
test-only executable. There is no fallback to remove in this C++ repo.
A downstream tool may still need stock Zword for routes this branch lacks.

| Read-only surface | Candidate boundary | Release blocker |
| --- | --- | --- |
| `inspect-xa-audio PATH` | First candidate for replacing an external stock invocation: single saved extent, exact catalog JSON and supported/non-supported media outcomes; no store, network, subprocess fallback or decoder | Exact retained-donor executable not tested, malformed/OS/CLI cases not exhaustive, no production approval |
| `inspect PATH` | ZIP32, static ar/COFF records, bounded ELF/Mach-O object metadata | Stock supports many more artifact families, and these are not interchangeable for unknown formats; no ZIP64 or generic extraction |
| `decompile` | Named x86-64 PE arithmetic fixture; user-facing paging verified only in this slice | Missing broad instructions, input types and actual upstream stores, modes and outputs; no full decompile compatibility |
| `pe-imports`, `pe-delay-imports`, `pe-exports` | Private runner: held content-hash binding, ordinary/delay table pages and internal preferred-VA index | No production command or stock-pinned parity. Cross-tag v0.2.3 adds `target_address` in export records. Legacy/ordinal/bound and all error cases not proved |
| `macho-slice-select`, `macho-slice-bytes` | Private runner: clean capture/publish/read chain for plain x86-64 and ARM64 dylibs, same content IDs as attested v0.2.3 | Broader thin-image validation, ARMv7, arm64e, executable entry/encryption/layout paths, and exact pinned executable comparison missing |
| Other pinned commands | Not implemented or not mapped to a supported user-facing route | Do not claim coverage based on internal helpers or common fixtures |

Coverage denominator remains 154 in the retained donor CLI; none are claimed
fully proved against that binary. Test-only helpers do not turn unsupported
public commands into supported commands.

### First candidate: XA catalog, not playback or decoding

Two independent comparison layers are separate from the pinned-source unit
assertions. CI checks the attested public **v0.2.3** stock binary (the retained
development import is a different pin). On Ubuntu, an independent FFmpeg
decoder reads freshly generated nonzero XA residuals wrapped as raw mode-2
sectors; the candidate reads the same sector bodies. Compare stream
membership, channel/sample-rate identification, decoded sample-frame counts
for 37.8 kHz stereo, and candidate refusal of stereo 18.9 kHz and mono
layouts. FFmpeg's broader codec support is not inherited by this catalog.
This is not a corpus of records from commercial media and is not a proof of
file-system error equivalence.

Before any defaulting, run the attested exact-pinned donor CLI and candidate
in separate clean directories on the same checksummed corpus. Include
independent FFmpeg probes, pinned tests, and a hash-pinned licensed set of
ordinary saved extents. Require exact normalized JSON, exit and stdout/stderr
channels for supported, malformed, unsupported, missing, inaccessible, and
changed inputs, with no decoder writes or fallback. Confirm repeated latency
on checksummed sizes including the work cap and record CPU/RAM and executable
identity; do not substitute previous PE timings. Keep any routing integration
opt-in until the exact executable comparison is independently accepted.
