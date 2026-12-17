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

### Shared PE address map

The C++ decompile entry point uses a sealed map based on pinned donor
`src/pe_metadata.rs` (`Pe::parse`, `mapped`, `map`). Headers and section
ranges are validated in both RVA and file coordinates, sorted independent of
table order, and looked up with explicit remaining file-backed extent. The
map is reusable independently of the existing x86-64 decompile decoder:
PE header parser → address map → byte ranges → export/import metadata →
CLI pages. The map itself does not make any new upstream command available.
The shared typed export records and cursor from `scan_exports` now feed
named decompile lookup. The next milestone is authenticated snapshot
resolution and CLI JSON for `pe-exports`; neither is implemented here.
PE32 is not exposed through the current decompile entry point.

The snapshot binding primitive validates the pinned store's lowercase SHA-256
ID syntax, applies a byte cap, checks the hash from a trusted provider, and
hands the consumer those same verified bytes rather than reopening a path.
The Linux primitive test uses OpenSSL to check a known digest; OpenSSL is not a
new runtime dependency. PE export JSON is separately checked against the pinned
`PePage<PeExport>` schema. Still needed: secure per-platform opening of store
candidates (canonical and repair), native SHA-256 provider wiring, production
parser integration, and exact pinned CLI differential proof. No new CLI
command is claimed or exposed.
