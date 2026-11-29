## 🦊 FoxPipe v3.0.0

**Secure • Simple • Reliable Data Streaming**

FoxPipe is a minimalist CLI tool for **end-to-end encrypted, optionally compressed data transfer** between two machines — no setup, no accounts, just a shared password.

**More about me / other projects:** [abhrankan.netlify.app](https://abhrankan.netlify.app)

> **v3.0** authenticates the *structure* of the stream, not just each chunk: truncation, dropped, reordered or replayed chunks, and a tampered compression flag are all detected and fail loudly. v3 is **not wire-compatible with v2** — both sides must be on v3 (see the [changelog](CHANGELOG.md) for details).
>
> **v2.0** replaces the v1 handshake (a password-derived key sent implicitly over the wire) with a **PAKE-based** handshake providing forward secrecy. v2 is **not wire-compatible with v1** — both sides must be on v2. A version mismatch fails cleanly with an explicit error rather than silently downgrading.

---

## 🚀 Why FoxPipe?

**Simple**
No servers, no login. Just run sender and receiver.

**Efficient**
Built-in `zlib` streaming compression reduces bandwidth usage automatically.

**Secure by Design**
Uses a **SPAKE2 PAKE handshake** (never sends the password or a password hash over the wire) combined with an **ephemeral X25519 key exchange** for forward secrecy, then **AES-256-GCM (AEAD)** to encrypt the actual stream.

**Resilient**
Includes chunk limits, decompression guards, session validation, and timeouts.

---

## 📥 Installation

Install directly from PyPI:
```bash
pip install foxpipe
```

---

## 🛠️ Usage

> ⚠️ **On passwords:** omit `-p` and FoxPipe will prompt you interactively (via `getpass`) — this is the recommended default, since anything passed with `-p` is visible in your shell history and to other local users via `ps`. For scripts and automation, use `--password-file <path>` (reads the first line of a file — keep it `chmod 600`) instead of `-p`.

### 1️⃣ Receiver (Destination)

Start this **first**:

```bash
foxpipe receive 8080 > backup.sql
# Password:
```

Allow external connections:

```bash
foxpipe receive 8080 --public > backup.sql
```

---

### 2️⃣ Sender (Source)

```bash
cat backup.sql | foxpipe send 192.168.1.5 8080
# Password:
```

---

## 📦 Advanced Usage

### 📁 Directory Transfer (Recommended)

```bash
# Sender
tar -cf - ./project | foxpipe send 1.2.3.4 9000

# Receiver
foxpipe receive 9000 | tar -xf -
```

---

### 📄 Direct File Transfer

```bash
foxpipe send 1.2.3.4 8080 --file image.iso
```

---

### 🚫 Disable Compression

For already compressed files:

```bash
foxpipe send 1.2.3.4 8080 --file video.mp4 --no-compress
```

---

### 🤖 Scripted / Non-Interactive Use

Interactive prompts aren't usable in cron jobs or CI. Use `--password-file` instead of `-p` — it keeps the password out of shell history and `ps`:

```bash
echo "secure-pass" > pw.txt && chmod 600 pw.txt

# Receiver
foxpipe receive 9000 --password-file pw.txt > backup.sql

# Sender
foxpipe send 1.2.3.4 9000 --password-file pw.txt --file backup.sql
```

`-p`/`--password` is still supported for quick one-off manual use, but prints a warning to stderr and should be avoided on shared/multi-user machines.

---

## 🔒 Security Model (v3.0)

* **Handshake:** SPAKE2 password-authenticated key exchange (symmetric, via the `spake2` library) — proves both sides know the shared password **without ever sending the password, or anything derived from it alone, over the wire**
* **Forward Secrecy:** an ephemeral X25519 key pair is generated fresh for every connection; the PAKE output and the X25519 shared secret are combined via **HKDF-SHA256** to derive the session key. A future password leak cannot decrypt previously captured sessions.
* **Key Confirmation:** before any data streams, each side sends `HMAC-SHA256(K_confirm, direction_label)` and verifies the peer's tag (constant-time comparison). A wrong password is caught **at the handshake**, with zero bytes streamed — not discovered later via a failed AES-GCM decrypt.
* **Encryption:** AES-256-GCM (authenticated encryption per chunk), keyed from the handshake's derived `K_payload`
* **Header binding:** the clear-text header (magic, version, **compression flag**, session id) is mixed into the HKDF key derivation, so a peer in the middle who changes any of it ends up with different keys and the handshake fails — before any data is streamed
* **Stream integrity:** each chunk's nonce is its position in the stream, tracked by the receiver and never sent, so a chunk that is dropped, reordered or replayed does not authenticate. The end of the stream is itself an authenticated final chunk, so cutting the stream short is detected. A receiver that does not see the authenticated end exits with an error; it never reports a truncated transfer as complete
* **Integrity & Authenticity:** provided by AES-GCM (AEAD) for data, by the counter nonces and final chunk for the stream as a whole, and by the handshake's HMAC confirmation step for the session key itself

> v1's Scrypt-derived-key handshake is gone. It was vulnerable to offline dictionary attacks (the salt was sent in cleartext, and the same static password-derived key both authenticated *and* encrypted every session — no forward secrecy). v2's PAKE handshake closes both gaps.
>
> The random `session_id` is sent on the wire and, since v3, is part of the header that is bound into the key derivation (as are the version and the compression flag). It is not secret; binding it simply means that nothing in the clear-text header can be altered in transit without the handshake failing.

---

## 🧭 Handshake Flow

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Receiver

    Note over S,R: 1. Password-Authenticated Key Exchange
    S->>R: SPAKE2 message (33 bytes)
    R->>S: SPAKE2 message (33 bytes)
    Note over S,R: Both derive shared PAKE secret<br/>(password never sent)

    Note over S,R: 2. Ephemeral Forward-Secrecy Exchange
    S->>R: X25519 ephemeral public key (32 bytes)
    R->>S: X25519 ephemeral public key (32 bytes)
    Note over S,R: Both derive X25519 shared secret

    Note over S,R: 3. Key Derivation
    Note over S,R: HKDF-SHA256(PAKE secret + X25519 secret)<br/>→ K_confirm, K_payload

    Note over S,R: 4. Key Confirmation
    S->>R: HMAC-SHA256(K_confirm, "sender") (32 bytes)
    R->>S: HMAC-SHA256(K_confirm, "receiver") (32 bytes)
    Note over S,R: Constant-time verify.<br/>Wrong password fails here — zero bytes streamed.

    Note over S,R: 5. Encrypted Stream
    S->>R: AES-256-GCM chunks (K_payload, nonce = chunk position, not sent)
    S->>R: Authenticated final chunk (end of stream)
```

Every step above is exactly what **Security Model (v3.0)** describes — this is just the same protocol laid out as a sequence rather than prose, to make the "no plaintext password, no data before confirmation" property easier to verify at a glance.

---

## ⚠️ Safety Measures

* **Max Chunk Size:** 10 MB
* **Session Timeout:** 300 seconds (idle)
* **Connection Timeout:** 15 seconds
* **Safe Streaming Decompression:** Protects against zip-bomb style attacks
* **DoS Protection:** Receiver enforces a global transfer limit (default **5GB**). 
  Adjust using `--limit` (e.g., `--limit 100` for 100GB).
* **Stray connections:** a probe, a silent peer, or a peer on another protocol version is reported and ignored; the receiver keeps listening. A *failed authentication* still ends the receiver, so it never hands out repeated password guesses.

---

## 🧠 Design Notes

* Uses **streaming compression (single zlib stream)**
* Uses a **deterministic, per-session counter nonce** (0, 1, 2, ... per chunk, 12 bytes, big-endian) rather than a random one — since the session key is already fresh per connection (see Forward Secrecy above), a counter gives *guaranteed* nonce uniqueness under that key instead of relying on the (already very large) birthday bound for random 96-bit nonces. Since v3 the nonce is not sent at all: the receiver counts chunks itself, which is what makes a dropped, reordered or replayed chunk fail to authenticate (and saves 12 bytes per chunk).
* Uses **SPAKE2 (symmetric) + ephemeral X25519 + HKDF-SHA256** for session key derivation
* Uses **constant-time comparison** for the handshake's key-confirmation HMAC
* Avoids buffering entire files → supports large transfers
* Minimal protocol → low overhead, easy to audit
* Handshake messages are fixed-size (SPAKE2 message 33 bytes, X25519 pubkey 32 bytes, confirmation tag 32 bytes) — no length-prefixing needed for the handshake itself

---

## ⚡ Quick Example

```bash
# Receiver
foxpipe receive 9000 --public > file.txt
# Password:

# Sender
foxpipe send <IP> 9000 --file file.txt
# Password:
```

---

## 📊 Benchmarks

`benchmarks/bench.py` runs a real sender and receiver over loopback, checks on every run that the received bytes are identical to what was sent, and prints a table. To reproduce:

```bash
python3 benchmarks/bench.py --size-mib 256 --runs 5
```

Measured on an AMD64 Family 25 Model 80 CPU (8 logical CPUs), Windows 11, Python 3.14.3, FoxPipe 2.1.0, 256 MiB payload, median of 5 runs:

| Payload | Mode | zlib ratio | Time (s) | Throughput (MiB/s) |
|---|---|---|---|---|
| log-like text | zlib on | 5.2x | 3.67 | 69.7 |
| log-like text | `--no-compress` | 5.2x | 0.59 | 435.9 |
| random bytes | zlib on | 1.0x | 8.07 | 31.7 |
| random bytes | `--no-compress` | 1.0x | 0.69 | 372.8 |

Each time includes a fixed cost of about 0.24 s per transfer (interpreter start, SPAKE2 handshake, shutdown).

How to read this:

- Loopback has no network, so this measures FoxPipe's own CPU cost. It is a ceiling, not a prediction of LAN or internet speed.
- Compression is the bottleneck, not encryption. Without it FoxPipe moves roughly 370–440 MiB/s (about 3–3.7 Gbit/s) here; with zlib on it tops out near 70 MiB/s on compressible text and 32 MiB/s on incompressible data, below what a gigabit link can carry (about 119 MiB/s).
- Rule of thumb derived from these numbers, assuming the link is the only other bottleneck: above roughly 0.5 Gbit/s, `--no-compress` is faster even for compressible data. On slower links, compression wins on compressible data because it puts about 5x less on the wire. For already-compressed data it never helps.
- The two `--no-compress` rows do identical work yet differ by about 15%, so treat the figures as good to roughly ±15%.
- These are one machine's results. Sender and receiver share its cores, so core count matters. Run the script on yours.

---

## ⚠️ Limitations

* Single connection only (one authenticated session, then the receiver exits)
* No resume support
* No file metadata (name/size handled externally)

---

---

## 🧪 Testing

```bash
pip install -r requirements.txt
python -m unittest discover -s tests
```

The suite runs the real CLI over loopback and includes a network attacker that tampers with, truncates, drops, reorders and replays the encrypted stream (without any key) and checks that every one of those is rejected and that wrong bytes are never written. It needs no network access and takes about 15 seconds.

## 🦊 Philosophy

> Build simple tools that are hard to misuse and easy to trust.
