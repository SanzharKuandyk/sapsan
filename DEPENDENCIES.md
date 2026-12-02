# Dependency review

Run `cargo audit --file Cargo.lock --deny yanked` before compiling when
the lockfile changes. Inspect the registry metadata and source of each changed
package. Look at changes to build scripts, proc macros, platform bindings,
bundled code, publishers and upstream release history. Assess ordinary
vulnerabilities by version, enabled features and reachability. Replace a
release with credible unresolved compromise evidence before building.

## Initial DTLS profile

The `sapsan-dtls` crate uses dimpl 0.9.0 with its RustCrypto provider and disables the
default provider and certificate-generation features. This avoids a bundled
native crypto build. Sapsan uses SHA-256 to check certificate pins and uses
the already selected P-256 and rand packages for the local signing key dimpl
requires from a client. The DTLS cookie is enabled and half-open sessions,
record queues, packet size, handshake time, and amplification are bounded.

The first review resolved and fetched the candidate without compiling it,
read exact release and yank metadata from the registry, checked published
manifests and upstream repository references, and inspected executable
build and macro entry points. RustSec reported no advisories or yank warnings
for the reviewed graph. Registry metadata and these checks provide evidence
about the reviewed releases. They cannot prove the absence of malicious code.

Older transitive releases include the curve25519-dalek derive companion,
`num-traits`, `rustc_version`, `subtle`, `nom`, `flagset`, and `fiat-crypto`.
These are published stable versions within the selected upstream dependency
constraints. Their roles are curve code generation, number traits, build
configuration, constant-time helpers, parsing, flags, and field arithmetic.

## Current advisory

RustSec reports RUSTSEC-2026-0620 for `curve25519-dalek` 5.0.0. Cargo's
reverse dependency tree shows that the only path to this crate is through
`x25519-dalek` in dimpl. RustSec lists the x-only multiplication used by
`x25519-dalek` as unaffected. The patched release is 5.1.0. The CI audit
still reports the finding. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
