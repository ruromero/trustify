# Native SBOM tooling

These standalone helpers require Python 3.11 or later and use only the standard
library. Run their tests from the repository root:

```sh
python3 -m unittest discover -s tools/sbom/tests -v
```

`native_inventory.resolve_source` checks a local `.crate` against the expected
`Cargo.lock` hash, then checks the native source subtree in the build against
the archive. The rules read native headers for AWS-LC, Zstandard, libgit2,
libssh2, XZ/liblzma, PCRE2, llhttp, zlib and Zstandard's xxHash subset. For
xdiff, ring's BoringSSL-derived code, and AWS-LC's Fiat Cryptography,
s2n-bignum and jitterentropy subsets, the identity is the crate archive checksum
and source path, not a guessed upstream version. Source identity **does not**
prove inclusion in `trustd`.

`enrich.py` accepts a version 1 JSON inventory with a `build` object (full
`revision`, `binary_sha256`, `target`, `edition`, and sorted `features`),
`link_map_sha256`, and `components`. Each component records `name`,
`description`, `source_path`, `source_sha256` and non-empty `members` (live
linker members); `version` can be absent for a source-identified snapshot.
`source_qualified` distinguishes copies that share a version but not a source.
The executable and lane options supplied to `enrich.py` must independently
match the inventory. Use `--cyclonedx INPUT` to compose into an existing
CycloneDX 1.5 document, or `--spdx --source-date-epoch SECONDS` to generate
supplemental SPDX 2.3. Both modes are offline.

## Linux x86-64 capture experiment

Set `TRUSTD_LINK_MAP_V1` to a fresh absolute path in an existing directory. Run
the standalone standard build once, with the same options as the release job:

```sh
evidence=$(mktemp -d)
TRUSTD_LINK_MAP_V1="$evidence/trustd.map" cargo build \
  --no-default-features --features trustify-trustd/trustify-ui,trustify-trustd/ui-console \
  --release --target=x86_64-unknown-linux-gnu \
  --message-format=json-render-diagnostics > "$evidence/cargo.jsonl"
```

This opt-in only adds map flags to `trustd`. Use a different map path for each
evidence run, even when reusing the Cargo cache. Keep the map, Cargo messages,
source revision, and hash of that run's executable together before moving or
overwriting the executable. Do not rebuild it separately to obtain the map.

`native_inventory.live_elf_inputs` reads retained linker inputs in a 64-bit ELF
LLD map. It is not yet wired to source attribution or the release workflow. The
composer assumes trusted evidence from the same build; it cannot establish that
a caller-supplied list of members came from the final link. Do not create an
inventory from Cargo dependency names, headers, or archived source alone.
