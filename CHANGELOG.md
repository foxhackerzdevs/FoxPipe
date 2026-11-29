# Changelog

All notable changes to FoxPipe are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

---

## [3.0.0]

**Security release. Not wire-compatible with 2.x:** both sides must upgrade. A 2.x sender talking to a 3.x receiver (or the reverse) fails cleanly; the 3.x receiver reports the peer's protocol version and keeps listening.

### Security
- **Truncation is now detected.** The end of the stream used to be a plaintext zero-length frame that anyone in the network path could inject, making the receiver print "Done" and exit 0 with a partial file. The end is now an authenticated final frame; a receiver that does not see it exits with an error.
- **Dropped, reordered and replayed chunks are now detected.** Each chunk was authenticated on its own, but its nonce was read from the wire and its position was never checked. In `--no-compress` mode such tampering was accepted silently (exit 0, corrupted output); in compressed mode it was caught only incidentally by zlib. Nonces are now counters tracked by the receiver and no longer sent.
- **The header is authenticated.** The compression flag, version and session id were sent in the clear and not bound to anything: clearing the flag on a compressed transfer made the receiver write the raw compressed bytes and exit 0. The header is now part of the HKDF key derivation, so changing it fails the handshake.
- Protocol labels moved to `v3` for domain separation from 2.x keys.

### Fixed
- **A stray connection no longer kills the receiver.** A single junk connection (port scan, health check, wrong protocol) made the receiver exit and the real sender get "connection refused". Strays, silent peers and wrong-version peers are now reported and ignored. A failed authentication is still fatal, deliberately: the receiver does not hand out repeated password guesses.
- Authentication failures of a frame now report "Frame authentication failed (…)" instead of an empty message.
- A compressed transfer whose zlib stream is incomplete is now an error.

### Added
- A test suite (`tests/`, `python -m unittest discover -s tests`): round trips of every input shape in both modes, authentication, stray connections, the receiver's size/decompression/transfer limits, the protocol primitives, an in-path attacker, and consistency checks of the version strings and docs.
- GitHub Actions workflow running the suite on Python 3.8 to 3.13.

### Changed
- Frames are 12 bytes smaller (the nonce is no longer sent) and carry one authenticated type byte.

---

## [2.1.1]

Documentation release. No protocol or functional changes; wire-compatible with 2.1.0 and 2.0.x. Published so the corrected README appears on PyPI, which only refreshes a project's description when a new version is uploaded.

### Fixed
- README: the `## ⚠️ Safety Measures` heading had been dropped when the Handshake Flow section was added, leaving its bullet list (chunk size, timeouts, decompression guard, transfer limit) orphaned under "Handshake Flow". Heading restored.
- `TOOL_VERSION` and the module docstring header now read `2.1.1`, so `foxpipe --version` matches the installed package.

### Docs
- Added a Benchmarks section with measured loopback results (256 MiB, median of 5 runs): about 370–440 MiB/s with `--no-compress` versus about 32–70 MiB/s with zlib on, so compression, not encryption, is the throughput limit. Caveats are stated alongside the numbers: loopback measures CPU cost rather than a real network, and run-to-run noise is roughly 15%.

### Added (repository only)
- `benchmarks/bench.py` — reproducible loopback benchmark that verifies byte-exact integrity on every run. Not part of the installed package.

---

## [2.1.0]

### Added
- `--password-file <path>` — reads the password from a file instead of argv. Recommended for scripts, cron jobs, and CI, where an interactive prompt isn't usable and `-p` would otherwise leak the password into shell history and `ps`.

### Changed
- `-p`/`--password` now prints a warning to stderr. Still supported for quick manual use; `--password-file` or the interactive prompt (the default when neither flag is given) are recommended instead.
- Per-chunk AES-GCM nonces are now a deterministic per-session counter (0, 1, 2, ...) instead of random. Not a fix for a live vulnerability — with a fresh session key per connection, random 96-bit nonces were already far below the collision-risk threshold at any realistic transfer size (NIST SP 800-38D). The change removes the need to reason about that bound at all: uniqueness is now guaranteed, not probabilistic. **No wire format change** — the nonce is still sent per chunk, so this only affects how the sender generates it.

### Fixed
- `TOOL_VERSION` and the module docstring header now match the package version exactly (previously `"2.0"` while the package was `2.0.x`).

### Docs
- Usage examples now lead with the interactive password prompt / `--password-file`, with a new "Scripted / Non-Interactive Use" section.
- Security Model and Design Notes updated to describe the counter-based nonce and the rationale for the change.

---

## [2.0.1]

Packaging and documentation only. No protocol or functional changes; wire-compatible with 2.0.0.

### Fixed
- Removed a stray leftover comment in `pyproject.toml`.

### Docs
- Added a portfolio link.
- Added a Mermaid sequence diagram of the v2 handshake (SPAKE2 → X25519 → HKDF → HMAC confirmation → AES-GCM stream), visualizing what the Security Model section already specified.

---

## [2.0.0]

Major release: replaces the v1 handshake entirely. **Not wire-compatible with v1** — both sides must be on v2. A version mismatch fails cleanly with an explicit error rather than silently downgrading.

### Changed
- Handshake is now a **SPAKE2 password-authenticated key exchange** combined with an **ephemeral X25519 key exchange**, deriving the session key via HKDF-SHA256. This provides forward secrecy: a future password leak cannot decrypt previously captured sessions.
- Added explicit **key confirmation** (HMAC-SHA256 tag exchange) before any data streams — a wrong password is now caught at the handshake, with zero bytes streamed, instead of surfacing later as a failed AES-GCM decrypt.

### Removed
- The v1 Scrypt-derived-key handshake, which sent its salt in cleartext and used the same static password-derived key to both authenticate and encrypt every session (no forward secrecy, vulnerable to offline dictionary attacks).

### Notes
- The random `session_id` sent on the wire is retained but is no longer cryptographically load-bearing — every connection already gets a fresh, unique session key from the PAKE + X25519 exchange. Kept as informational metadata only.

[2.1.1]: https://github.com/foxhackerzdevs/FoxPipe/releases/tag/v2.1.1
[2.1.0]: https://github.com/foxhackerzdevs/FoxPipe/releases/tag/v2.1.0
[2.0.1]: https://github.com/foxhackerzdevs/FoxPipe/releases/tag/v2.0.1
[2.0.0]: https://github.com/foxhackerzdevs/FoxPipe/releases/tag/v2.0.0
