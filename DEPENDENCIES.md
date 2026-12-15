# Dependency review

Run `cargo audit --file Cargo.lock --deny yanked` before compiling when
the lockfile changes. Inspect the registry metadata and source of each changed
package. Look at changes to build scripts, proc macros, platform bindings,
bundled code, publishers and upstream release history. Assess ordinary
vulnerabilities by version, enabled features and reachability. Replace a
release with credible unresolved compromise evidence before building.

## Initial DTLS profile

The `sapsan-dtls` crate uses `dimpl` 0.9.0 with its RustCrypto provider and disables the
default provider and certificate-generation features. This avoids a bundled
native crypto build. Sapsan uses SHA-256 to check certificate pins and uses
the already selected P-256 and rand packages for the local signing key `dimpl`
requires from a client. The DTLS cookie is enabled and half-open sessions,
record queues, packet size, handshake time, and amplification are bounded.

The first review resolved and fetched the candidate without compiling it,
read exact release and yank metadata from the registry, checked published
manifests and upstream repository references, and inspected executable
build and macro entry points.

Older transitive releases include the `curve25519-dalek` derive companion,
`num-traits`, `rustc_version`, `subtle`, `nom`, `flagset`, and `fiat-crypto`.
These are published stable versions within the selected upstream dependency
constraints. Their roles are curve code generation, number traits, build
configuration, constant-time helpers, parsing, flags, and field arithmetic.

## Steam transport backend (`sapsan-steam`)

The optional `sapsan-steam` crate uses `steamworks` 0.13.1 (and `steamworks-sys` 0.13.0)
from `https://github.com/Noxime/steamworks-rs` (owners: `Noxime`, `Thinkofname`,
`Cldfire`, `james7132`). `steamworks` has no build script and depends only on
`bitflags`, `paste`, `thiserror`, and `steamworks-sys`. `steamworks-sys`'s `build.rs`
copies the bundled platform Steamworks SDK redistributable (`steam_api64.dll` /
`libsteam_api.so` / `libsteam_api.dylib`) to `OUT_DIR` and emits standard linker
directives; `rebuild-bindings` is disabled by default.

`cargo audit` notes `RUSTSEC-2024-0436` (informational `unmaintained` warning) on
`paste` 1.0.15, which is a compile-time identifier-concatenation macro pulled in
transitively by `steamworks` 0.13.1. No vulnerability or compromise is reported.

## Lockfile security updates (2026-12-15)

- Upgraded `curve25519-dalek` `5.0.0` → `5.1.0` (published 2026-11-29 by
  `dalek-cryptography`) to resolve `RUSTSEC-2026-0620`.
- Upgraded `ecdsa` `0.17.0` (yanked) → `0.17.1` (published 2026-12-09 by
  `rustcrypto:signatures` / `tarcieri`) to resolve `RUSTSEC-2026-0675`
  (P-521 prehash nonce reuse; Sapsan uses P-256).
- Pinned `serde`, `serde_core`, and `serde_derive` to unyanked `1.0.228`
  after `1.0.229` was yanked.
- `cargo audit --file Cargo.lock --deny yanked` passes with zero vulnerabilities
  and zero yanked crates.
