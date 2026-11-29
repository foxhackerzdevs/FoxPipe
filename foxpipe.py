#!/usr/bin/env python3
"""
FoxPipe v3.0.0 - Secure • Simple • Reliable Data Streaming

v2.0: replaces the v1 password-hash handshake (vulnerable to offline
dictionary attacks, no forward secrecy) with SPAKE2 PAKE + ephemeral
X25519 key exchange + explicit key confirmation. See handshake_client()
/ handshake_server() below. Not wire-compatible with v1 by design --
a version mismatch fails cleanly rather than silently downgrading.

v3.0 authenticates the *structure* of the stream, not just each chunk: the header
(including the compression flag) is bound into the session keys, chunk nonces are
counters tracked by the receiver (so dropped, reordered or replayed chunks fail),
and the end of the stream is an authenticated final chunk (so truncation fails).
Not wire-compatible with v2; a version mismatch fails cleanly.
"""

import socket
import argparse
import sys
import secrets
import time
import hmac
import hashlib
import getpass
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

try:
    from spake2 import SPAKE2_Symmetric
except ImportError:
    sys.exit("[-] Missing dependency: pip install spake2")

# =========================
# CONFIG
# =========================
CHUNK_SIZE = 65536
MAGIC = b"FOXPIPE"
VERSION = 3
TOOL_VERSION = "3.0.0"

FLAG_COMPRESS = 0b00000001

SESSION_ID_LEN = 8
HEADER_LEN = len(MAGIC) + 2 + SESSION_ID_LEN  # magic, version, flags, session id

# Every frame is AES-GCM(plaintext = 1 type byte + payload). The type byte is authenticated.
FRAME_DATA = 0
FRAME_FINAL = 1
TAG_LEN = 16
MIN_FRAME = 1 + TAG_LEN
NONCE_LEN = 12

MAX_CHUNK = 10_000_000
TIMEOUT = 15
SESSION_TIMEOUT = 300

PAKE_ID = b"foxpipe-v3-pake"
HKDF_INFO = b"foxpipe-v3-session-derivation"
CONFIRM_LABEL_CLIENT = b"foxpipe-v3-confirm-client"
CONFIRM_LABEL_SERVER = b"foxpipe-v3-confirm-server"

SPAKE2_MSG_LEN = 33
X25519_PUBKEY_LEN = 32
CONFIRM_TAG_LEN = 32


# =========================
# PAKE HANDSHAKE
# =========================
def _derive_master_key(pake_key, dh_secret, header):
    # The clear-text header (magic, version, flags, session id) is part of the key derivation, so a
    # peer in the middle who changes any of it ends up with different keys and the handshake fails.
    hkdf = HKDF(algorithm=hashes.SHA256(), length=64, salt=pake_key, info=HKDF_INFO + header)
    master = hkdf.derive(dh_secret)
    return master[:32], master[32:]  # K_payload, K_confirm


def handshake_client(sock, password, header):
    """
    Client (sender) side of the v2 handshake. Returns AESGCM(K_payload)
    on success, or raises ConnectionError with a clear message on
    authentication failure -- never proceeds to stream data on mismatch.
    """
    sp = SPAKE2_Symmetric(password.encode(), idSymmetric=PAKE_ID)
    pake_msg = sp.start()
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes_raw()

    sock.sendall(pake_msg + eph_pub_bytes)
    peer_blob = recv_exact(sock, SPAKE2_MSG_LEN + X25519_PUBKEY_LEN)
    peer_pake_msg = peer_blob[:SPAKE2_MSG_LEN]
    peer_pub_bytes = peer_blob[SPAKE2_MSG_LEN:]

    pake_key = sp.finish(peer_pake_msg)
    dh_secret = eph_priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes))
    k_payload, k_confirm = _derive_master_key(pake_key, dh_secret, header)

    own_confirm = hmac.new(k_confirm, CONFIRM_LABEL_CLIENT, hashlib.sha256).digest()
    sock.sendall(own_confirm)
    peer_confirm = recv_exact(sock, CONFIRM_TAG_LEN)
    expected_peer_confirm = hmac.new(k_confirm, CONFIRM_LABEL_SERVER, hashlib.sha256).digest()

    if not hmac.compare_digest(peer_confirm, expected_peer_confirm):
        raise ConnectionError("Authentication failed (wrong password or MITM)")

    return AESGCM(k_payload)


def handshake_server(sock, password, header):
    """Server (receiver) side of the v2 handshake. See handshake_client()."""
    sp = SPAKE2_Symmetric(password.encode(), idSymmetric=PAKE_ID)
    pake_msg = sp.start()
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes_raw()

    peer_blob = recv_exact(sock, SPAKE2_MSG_LEN + X25519_PUBKEY_LEN)
    peer_pake_msg = peer_blob[:SPAKE2_MSG_LEN]
    peer_pub_bytes = peer_blob[SPAKE2_MSG_LEN:]
    sock.sendall(pake_msg + eph_pub_bytes)

    pake_key = sp.finish(peer_pake_msg)
    dh_secret = eph_priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes))
    k_payload, k_confirm = _derive_master_key(pake_key, dh_secret, header)

    peer_confirm = recv_exact(sock, CONFIRM_TAG_LEN)
    own_confirm = hmac.new(k_confirm, CONFIRM_LABEL_SERVER, hashlib.sha256).digest()
    sock.sendall(own_confirm)
    expected_peer_confirm = hmac.new(k_confirm, CONFIRM_LABEL_CLIENT, hashlib.sha256).digest()

    if not hmac.compare_digest(peer_confirm, expected_peer_confirm):
        raise ConnectionError("Authentication failed (wrong password or MITM)")

    return AESGCM(k_payload)


# =========================
# ENCRYPT / DECRYPT
# =========================
def _nonce(counter):
    return counter.to_bytes(NONCE_LEN, "big")


def seal_frame(aes, counter, payload, final=False):
    """Encrypt one frame. The nonce is the frame's position in the stream and is NOT sent: the
    receiver derives it from its own count, so a dropped, reordered or replayed frame cannot
    authenticate. The frame type (data or final) is inside the encrypted, authenticated plaintext."""
    kind = bytes([FRAME_FINAL if final else FRAME_DATA])
    return aes.encrypt(_nonce(counter), kind + payload, None)


def open_frame(aes, counter, sealed):
    """Decrypt frame number `counter`. Returns (is_final, payload). Raises InvalidTag if the frame
    was modified or is not the frame expected at this position."""
    plain = aes.decrypt(_nonce(counter), sealed, None)
    kind = plain[0]
    if kind not in (FRAME_DATA, FRAME_FINAL):
        raise ValueError("unknown frame type")
    return kind == FRAME_FINAL, plain[1:]


# =========================
# SOCKET UTIL
# =========================
def recv_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")
        data += chunk
    return data


# =========================
# SAFE DECOMPRESSION
# =========================
def safe_decompress_stream(decompressor, data, limit):
    out = decompressor.decompress(data, limit)
    if decompressor.unconsumed_tail:
        raise ValueError("Decompression exceeded safe limit")
    return out


# =========================
# SENDER
# =========================
def send_data(host, port, password, file_path=None, compress=True):
    print(f"FoxPipe v{TOOL_VERSION} | SEND", file=sys.stderr)

    try:
        source = open(file_path, "rb") if file_path else sys.stdin.buffer
    except Exception as e:
        sys.exit(f"[-] File error: {e}")

    flags = FLAG_COMPRESS if compress else 0
    session_id = secrets.token_bytes(SESSION_ID_LEN)

    compressor = zlib.compressobj() if compress else None

    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            sock.settimeout(TIMEOUT)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            # Handshake
            header = MAGIC + bytes([VERSION, flags]) + session_id
            sock.sendall(header)
            aes = handshake_client(sock, password, header)

            print(f"[+] Connected → {host}:{port}", file=sys.stderr)

            total = 0
            start = time.time()
            last = time.time()
            frame_counter = 0
            COUNTER_MAX = (1 << (NONCE_LEN * 8)) - 1  # 2**96 - 1

            def send_frame(payload, final=False):
                nonlocal frame_counter
                if frame_counter > COUNTER_MAX:
                    # Unreachable at any realistic transfer size (2**96 chunks),
                    # but never silently wrap a nonce -- fail loudly instead.
                    raise RuntimeError("Nonce counter exhausted; aborting to avoid reuse")
                sealed = seal_frame(aes, frame_counter, payload, final)
                frame_counter += 1
                sock.sendall(len(sealed).to_bytes(4, "big") + sealed)

            while True:
                if time.time() - last > SESSION_TIMEOUT:
                    sys.exit("\n[-] Session timeout")

                chunk = source.read(CHUNK_SIZE)
                if not chunk:
                    break

                payload = compressor.compress(chunk) if compress else chunk

                if payload:
                    send_frame(payload)

                total += len(chunk)
                last = time.time()

                elapsed = time.time() - start
                speed = (total / 1024) / elapsed if elapsed else 0

                print(f"\r[>] {total/1024:.2f} KB | {speed:.2f} KB/s",
                      end="", file=sys.stderr)

            # Flush compression
            if compress:
                tail = compressor.flush()
                if tail:
                    send_frame(tail)

            # Authenticated end of stream. A receiver that never sees this frame treats the
            # transfer as truncated, so nobody in the path can cut the stream short unnoticed.
            send_frame(b"", final=True)
            sock.shutdown(socket.SHUT_WR)

            print("\n[+] Done", file=sys.stderr)

    except Exception as e:
        sys.exit(f"\n[-] Sender error: {e}")

    finally:
        if file_path:
            source.close()


# =========================
# RECEIVER
# =========================
class _StrayConnection(Exception):
    """A connection that is not a FoxPipe session: a probe, a silent peer, another protocol or version."""


def _read_header(conn):
    """Parse the clear-text session header. Anything wrong here is a stray connection, not a
    password guess, so the receiver reports it and keeps listening."""
    try:
        header = recv_exact(conn, HEADER_LEN)
    except OSError as e:  # ConnectionError and socket.timeout are both OSError
        raise _StrayConnection(f"no valid header ({e})")
    if header[:len(MAGIC)] != MAGIC:
        raise _StrayConnection("not a FoxPipe client")
    peer_version = header[len(MAGIC)]
    if peer_version != VERSION:
        raise _StrayConnection(f"protocol version {peer_version} (this receiver speaks version {VERSION})")
    return header


def _receive_session(conn, header, password, max_total):
    flags = header[len(MAGIC) + 1]
    compressed = bool(flags & FLAG_COMPRESS)
    decompressor = zlib.decompressobj()

    try:
        aes = handshake_server(conn, password, header)
    except ConnectionError as e:
        sys.exit(f"[-] {e}")

    total = 0
    start = time.time()
    counter = 0

    while True:
        length = int.from_bytes(recv_exact(conn, 4), "big")

        if length < MIN_FRAME or length > MAX_CHUNK:
            sys.exit("\n[-] Invalid size")

        sealed = recv_exact(conn, length)
        try:
            final, payload = open_frame(aes, counter, sealed)
        except InvalidTag:
            sys.exit("\n[-] Frame authentication failed "
                     "(data was modified, dropped, reordered, replayed or the stream was truncated)")
        counter += 1

        if final:
            if payload:
                sys.exit("\n[-] Malformed final frame")
            break

        output = safe_decompress_stream(decompressor, payload, MAX_CHUNK) if compressed else payload

        if output:
            sys.stdout.buffer.write(output)
            sys.stdout.buffer.flush()
            total += len(output)

        if total > max_total:
            sys.exit("\n[-] Transfer exceeded safety limit")

        elapsed = time.time() - start
        speed = (total / 1024) / elapsed if elapsed else 0

        print(f"\r[<] {total/1024:.2f} KB | {speed:.2f} KB/s",
              end="", file=sys.stderr)

    # Final flush
    if compressed:
        remaining = decompressor.flush()
        if remaining:
            sys.stdout.buffer.write(remaining)
            sys.stdout.buffer.flush()
        if not decompressor.eof:
            sys.exit("\n[-] Compressed stream ended early")

    print("\n[+] Done", file=sys.stderr)


def receive_data(port, password, public, max_gb):
    print(f"FoxPipe v{TOOL_VERSION} | RECEIVE", file=sys.stderr)
    print("[i] Start this FIRST, then run sender", file=sys.stderr)

    bind = "0.0.0.0" if public else "127.0.0.1"
    max_total = max_gb * 1024 * 1024 * 1024

    try:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind, port))
            sock.listen(1)

            print(f"[+] Listening on {bind}:{port}", file=sys.stderr)

            while True:
                conn, addr = sock.accept()
                conn.settimeout(TIMEOUT)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                with conn:
                    try:
                        header = _read_header(conn)
                    except _StrayConnection as e:
                        print(f"[!] Ignored connection from {addr[0]}:{addr[1]}: {e}", file=sys.stderr)
                        continue

                    print(f"[+] Connected ← {addr}", file=sys.stderr)
                    # From here on the peer speaks FoxPipe. A failed authentication or a bad
                    # stream is fatal: the receiver does not hand out repeated password guesses.
                    _receive_session(conn, header, password, max_total)
                break

    except Exception as e:
        sys.exit(f"\n[-] Receiver error: {e}")


# =========================
# MAIN
# =========================
def resolve_password(password_arg, password_file_arg):
    """
    Resolve the shared password, safest option first:
      1. --password-file  (not visible in shell history or `ps`)
      2. -p / --password  (visible in shell history and `ps` -- warns)
      3. interactive prompt via getpass (safest; never touches argv or history)
    """
    if password_file_arg:
        try:
            with open(password_file_arg, "r") as f:
                return f.readline().rstrip("\n")
        except Exception as e:
            sys.exit(f"[-] Could not read --password-file: {e}")

    if password_arg:
        print(
            "[!] Warning: -p/--password is visible in shell history and to other "
            "local users via `ps`. Prefer --password-file or omit -p to be prompted.",
            file=sys.stderr,
        )
        return password_arg

    return getpass.getpass("Password: ")


def main():
    parser = argparse.ArgumentParser(description="FoxPipe")
    parser.add_argument('--version', action='version', version=f'FoxPipe {TOOL_VERSION}')

    sub = parser.add_subparsers(dest="mode", required=True)

    s = sub.add_parser("send")
    s.add_argument("host")
    s.add_argument("port", type=int)
    s.add_argument("-p", "--password", help="Insecure: visible in shell history and `ps`. Prefer --password-file or the interactive prompt.")
    s.add_argument("--password-file", help="Read password from the first line of this file (recommended for scripts/automation)")
    s.add_argument("--file")
    s.add_argument("--no-compress", action="store_true")

    r = sub.add_parser("receive")
    r.add_argument("port", type=int)
    r.add_argument("-p", "--password", help="Insecure: visible in shell history and `ps`. Prefer --password-file or the interactive prompt.")
    r.add_argument("--password-file", help="Read password from the first line of this file (recommended for scripts/automation)")
    r.add_argument("--public", action="store_true")
    r.add_argument("--limit", type=int, default=5, help="Total GB limit (default: 5)")

    args = parser.parse_args()

    password = resolve_password(args.password, args.password_file)
    if not password.strip():
        sys.exit("[-] Password required")

    if args.mode == "send":
        send_data(
            args.host,
            args.port,
            password,
            args.file,
            compress=not args.no_compress
        )
    else:
        receive_data(args.port, password, args.public, args.limit)


# =========================
# ENTRY
# =========================
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted", file=sys.stderr)
        sys.exit(130)
