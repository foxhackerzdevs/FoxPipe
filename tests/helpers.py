"""Test helpers: process control, an in-path attacker relay, and an authenticated peer.

Run the whole suite with:  python -m unittest discover -s tests
"""
import os
import socket
import struct
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FOXPIPE = os.environ.get("FOXPIPE_PATH", os.path.join(ROOT, "foxpipe.py"))
sys.path.insert(0, ROOT)

import foxpipe  # noqa: E402

PASSWORD = "correct horse battery staple"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_until_listening(proc):
    # Never probe the port by connecting: the receiver serves exactly one real session, and a
    # probe would be read as a (stray) connection. Wait for its own announcement instead.
    while True:
        line = proc.stderr.readline()
        if not line or b"Listening on" in line:
            return


def start_receiver(port, password=PASSWORD, extra=()):
    proc = subprocess.Popen(
        [sys.executable, FOXPIPE, "receive", str(port), "-p", password, *extra],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _wait_until_listening(proc)
    return proc


def start_receiver_with(port, setup, password=PASSWORD, max_gb=5):
    """Start a receiver after running `setup` (python source) to tweak module constants,
    e.g. a shorter TIMEOUT, so slow-path behaviour can be tested quickly."""
    code = ("import sys; sys.path.insert(0, %r); import foxpipe; %s; "
            "foxpipe.receive_data(%d, %r, False, %r)" % (ROOT, setup, port, password, max_gb))
    proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _wait_until_listening(proc)
    return proc


def run_sender(port, data=b"", password=PASSWORD, extra=(), timeout=60):
    return subprocess.run(
        [sys.executable, FOXPIPE, "send", "127.0.0.1", str(port), "-p", password, *extra],
        input=data, capture_output=True, timeout=timeout)


def finish(proc, timeout=30):
    """Wait for a receiver; returns (exit code, stdout bytes, stderr text)."""
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        return None, out, err.decode(errors="replace")
    return proc.returncode, out, err.decode(errors="replace")


def transfer(data, send_extra=(), recv_extra=(), send_password=PASSWORD, recv_password=PASSWORD):
    """One loopback transfer. Returns (receiver exit, receiver stdout, receiver stderr, sender result)."""
    port = free_port()
    receiver = start_receiver(port, recv_password, recv_extra)
    # Drain receiver stdout/stderr concurrently so large transfers cannot deadlock on full OS pipes.
    result = {}
    reader = threading.Thread(target=lambda: result.update({"recv": finish(receiver)}), daemon=True)
    reader.start()
    sender = run_sender(port, data, send_password, send_extra)
    reader.join()
    code, out, err = result["recv"]
    return code, out, err, sender


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


class Relay(threading.Thread):
    """An attacker in the network path. It forwards the header and handshake untouched, then lets
    `mutate(frames)` rewrite the sender's frames. It never has a key or the password.

    `mutate` returns the frames to forward, or (frames, tail) to append raw bytes after them.
    `edit_header` may change the 17 clear-text header bytes before they are forwarded.
    """

    def __init__(self, target_port, mutate=None, edit_header=None):
        super().__init__(daemon=True)
        self.listen_port = free_port()
        self.target_port = target_port
        self.mutate = mutate
        self.edit_header = edit_header
        self.error = None
        self._server = socket.socket()
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", self.listen_port))
        self._server.listen(1)

    def run(self):
        try:
            client, _ = self._server.accept()
            upstream = socket.create_connection(("127.0.0.1", self.target_port))

            def downstream():  # receiver -> sender, forwarded blindly
                try:
                    while True:
                        data = upstream.recv(65536)
                        if not data:
                            break
                        client.sendall(data)
                except OSError:
                    pass

            threading.Thread(target=downstream, daemon=True).start()
            header = recv_exact(client, foxpipe.HEADER_LEN)
            if self.edit_header:
                header = self.edit_header(header)
            upstream.sendall(header)
            upstream.sendall(recv_exact(client, foxpipe.SPAKE2_MSG_LEN + foxpipe.X25519_PUBKEY_LEN))
            upstream.sendall(recv_exact(client, foxpipe.CONFIRM_TAG_LEN))

            frames = []
            while True:  # the sender ends the stream by closing its side after the final frame
                try:
                    length = struct.unpack(">I", recv_exact(client, 4))[0]
                except EOFError:
                    break
                frames.append(recv_exact(client, length))

            result = self.mutate(frames) if self.mutate else frames
            tail = b""
            if isinstance(result, tuple):
                result, tail = result
            for frame in result:
                upstream.sendall(struct.pack(">I", len(frame)) + frame)
            if tail:
                upstream.sendall(tail)
            try:
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            threading.Event().wait(0.3)
            upstream.close()
            client.close()
        except Exception as exc:  # surfaced by tests that care
            self.error = exc
        finally:
            self._server.close()


def through_relay(data, mutate=None, edit_header=None, send_extra=(), recv_password=PASSWORD):
    """Transfer `data` with an attacker in the middle. Returns (receiver exit, stdout, stderr)."""
    port = free_port()
    receiver = start_receiver(port, recv_password)
    relay = Relay(port, mutate, edit_header)
    relay.start()
    run_sender(relay.listen_port, data, extra=send_extra)
    return finish(receiver)


class AuthenticatedPeer:
    """A legitimate, authenticated sender that can send frames a normal sender never would."""

    def __init__(self, port, password=PASSWORD, flags=foxpipe.FLAG_COMPRESS):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        header = foxpipe.MAGIC + bytes([foxpipe.VERSION, flags]) + os.urandom(foxpipe.SESSION_ID_LEN)
        self.sock.sendall(header)
        self.aes = foxpipe.handshake_client(self.sock, password, header)
        self.counter = 0

    def send_sealed(self, payload, final=False):
        sealed = foxpipe.seal_frame(self.aes, self.counter, payload, final)
        self.counter += 1
        self.sock.sendall(len(sealed).to_bytes(4, "big") + sealed)

    def send_raw(self, raw):
        self.sock.sendall(raw)

    def close(self):
        self.sock.close()
