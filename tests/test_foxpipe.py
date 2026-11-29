"""FoxPipe test suite. Run with:  python -m unittest discover -s tests

Most tests start the real CLI in subprocesses over loopback; a few exercise the protocol
functions directly. Nothing here needs network access.
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
import zlib

from helpers import (PASSWORD, ROOT, AuthenticatedPeer, FOXPIPE, finish, foxpipe, free_port,
                     recv_exact, run_sender, start_receiver, start_receiver_with, through_relay, transfer)

KIB = 1024
MODES = (("compressed", ()), ("no-compress", ("--no-compress",)))


def pseudo_random(n, seed=1):
    """Deterministic, incompressible bytes (works on every supported Python, unlike randbytes)."""
    import random
    return random.Random(seed).getrandbits(8 * n).to_bytes(n, "big") if n else b""


class RoundTripTests(unittest.TestCase):
    def check(self, data, extra=()):
        code, out, err, sender = transfer(data, send_extra=extra)
        self.assertEqual(code, 0, err)
        self.assertEqual(sender.returncode, 0, sender.stderr.decode(errors="replace"))
        self.assertEqual(out, data)

    def test_inputs_of_every_shape_round_trip_in_both_modes(self):
        chunk = foxpipe.CHUNK_SIZE
        cases = [
            ("empty", b""),
            ("one byte", b"x"),
            ("every byte value", bytes(range(256)) * 100),
            ("exactly one chunk", pseudo_random(chunk)),
            ("one chunk plus one byte", pseudo_random(chunk + 1)),
            ("several chunks", pseudo_random(5 * chunk + 123)),
        ]
        for label, data in cases:
            for mode, extra in MODES:
                with self.subTest(case=label, mode=mode):
                    self.check(data, extra)

    def test_highly_compressible_data_does_not_trip_the_decompression_limit(self):
        self.check(b"\0" * (8 * 1024 * KIB))

    def test_sending_a_file_with_the_file_option(self):
        data = pseudo_random(200 * KIB)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "payload.bin")
            with open(path, "wb") as handle:
                handle.write(data)
            port = free_port()
            receiver = start_receiver(port)
            result = {}
            import threading
            reader = threading.Thread(target=lambda: result.update({"recv": finish(receiver)}), daemon=True)
            reader.start()
            sender = run_sender(port, b"", extra=("--file", path))
            reader.join()
            code, out, err = result["recv"]
        self.assertEqual((code, sender.returncode), (0, 0), err)
        self.assertEqual(out, data)

    def test_data_goes_to_stdout_and_messages_to_stderr(self):
        code, out, err, _ = transfer(b"payload")
        self.assertEqual(out, b"payload")
        self.assertIn("Done", err)

    def test_password_files_with_unix_and_windows_line_endings_agree(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = {}
            for name, ending in (("lf", b"\n"), ("crlf", b"\r\n")):
                files[name] = os.path.join(tmp, name)
                with open(files[name], "wb") as handle:
                    handle.write(b"shared secret" + ending)
            for sender_file, receiver_file in (("lf", "lf"), ("crlf", "crlf"), ("crlf", "lf"), ("lf", "crlf")):
                with self.subTest(sender=sender_file, receiver=receiver_file):
                    port = free_port()
                    receiver = subprocess.Popen(
                        [sys.executable, FOXPIPE, "receive", str(port), "--password-file", files[receiver_file]],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    while b"Listening" not in receiver.stderr.readline():
                        pass
                    subprocess.run(
                        [sys.executable, FOXPIPE, "send", "127.0.0.1", str(port), "--password-file", files[sender_file]],
                        input=b"data", capture_output=True, timeout=30)
                    code, out, _ = finish(receiver)
                    self.assertEqual((code, out), (0, b"data"))


class AuthenticationTests(unittest.TestCase):
    def test_wrong_password_is_rejected_and_nothing_is_written(self):
        for mode, extra in MODES:
            with self.subTest(mode=mode):
                code, out, err, sender = transfer(b"secret data" * 1000, send_extra=extra, recv_password="not the password")
                self.assertEqual(out, b"")
                self.assertNotEqual(code, 0)
                self.assertIn("Authentication failed", err)
                self.assertNotEqual(sender.returncode, 0)

    def test_a_failed_authentication_ends_the_receiver(self):
        # By design the receiver does not stay up to hand out repeated password guesses.
        port = free_port()
        receiver = start_receiver(port)
        run_sender(port, b"x", password="wrong guess")
        code, _, _ = finish(receiver)
        self.assertNotEqual(code, 0)
        self.assertNotEqual(run_sender(port, b"x").returncode, 0)  # nothing is listening any more

    def test_empty_password_is_refused(self):
        result = subprocess.run([sys.executable, FOXPIPE, "send", "127.0.0.1", "9", "-p", "   "],
                                input=b"", capture_output=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Password required", result.stderr)


class StreamIntegrityTests(unittest.TestCase):
    """An attacker in the network path, without any key, changes the encrypted stream.
    Whatever it does, the receiver must fail loudly and must never write wrong bytes."""

    DATA = pseudo_random(400 * KIB, seed=7)

    def assert_rejected(self, mutate=None, edit_header=None, mode_extra=(), message=None):
        seen = []

        def spy(frames):
            seen.append(len(frames))
            return mutate(frames) if mutate else frames

        code, out, err = through_relay(self.DATA, spy if mutate else None, edit_header, send_extra=mode_extra)
        if mutate:  # the attack must really have had several frames to work on
            self.assertTrue(seen and seen[0] >= 5, "test data produced too few frames to tamper with")
        self.assertNotEqual(code, 0, "receiver reported success after the stream was tampered with")
        self.assertTrue(self.DATA.startswith(out), "receiver wrote bytes that are not a prefix of the data")
        self.assertLess(len(out), len(self.DATA))
        if message:
            self.assertIn(message, err)

    def for_each_mode(self, check):
        for mode, extra in MODES:
            with self.subTest(mode=mode):
                check(extra)

    def test_an_untouched_stream_passes_through_the_relay(self):
        for mode, extra in MODES:
            with self.subTest(mode=mode):
                code, out, _ = through_relay(self.DATA, lambda frames: frames, send_extra=extra)
                self.assertEqual((code, out), (0, self.DATA))

    def test_flipping_a_ciphertext_bit_is_detected(self):
        def flip(frames):
            frames = list(frames)
            damaged = bytearray(frames[2])
            damaged[20] ^= 1
            frames[2] = bytes(damaged)
            return frames
        self.for_each_mode(lambda extra: self.assert_rejected(flip, mode_extra=extra, message="authentication failed"))

    def test_cutting_the_connection_before_the_end_is_detected(self):
        self.for_each_mode(lambda extra: self.assert_rejected(lambda f: (f[:3], b""), mode_extra=extra))

    def test_truncating_and_injecting_the_old_plaintext_end_marker_is_detected(self):
        self.for_each_mode(lambda extra: self.assert_rejected(lambda f: (f[:2], b"\0\0\0\0"), mode_extra=extra))

    def test_truncating_with_a_clean_close_is_detected(self):
        self.for_each_mode(lambda extra: self.assert_rejected(lambda f: (f[:2], b""), mode_extra=extra))

    def test_replaying_the_real_final_frame_early_is_detected(self):
        self.for_each_mode(lambda extra: self.assert_rejected(lambda f: f[:2] + [f[-1]], mode_extra=extra))

    def test_dropping_a_frame_is_detected(self):
        self.for_each_mode(lambda extra: self.assert_rejected(lambda f: f[:2] + f[3:], mode_extra=extra))

    def test_reordering_frames_is_detected(self):
        self.for_each_mode(lambda extra: self.assert_rejected(lambda f: [f[0], f[2], f[1]] + f[3:], mode_extra=extra))

    def test_replaying_a_frame_is_detected(self):
        self.for_each_mode(lambda extra: self.assert_rejected(lambda f: f[:2] + [f[1]] + f[2:], mode_extra=extra))

    def test_bytes_after_the_authenticated_end_cannot_change_the_output(self):
        for mode, extra in MODES:
            with self.subTest(mode=mode):
                code, out, _ = through_relay(self.DATA, lambda f: f + [f[-1]], send_extra=extra)
                self.assertEqual((code, out), (0, self.DATA))

    def test_changing_the_compression_flag_is_detected(self):
        flags_at = len(foxpipe.MAGIC) + 1
        clear = lambda h: h[:flags_at] + bytes([0]) + h[flags_at + 1:]
        setit = lambda h: h[:flags_at] + bytes([1]) + h[flags_at + 1:]
        self.assert_rejected(edit_header=clear, mode_extra=(), message="Authentication failed")
        self.assert_rejected(edit_header=setit, mode_extra=("--no-compress",), message="Authentication failed")

    def test_changing_the_session_id_is_detected(self):
        at = len(foxpipe.MAGIC) + 2
        self.assert_rejected(edit_header=lambda h: h[:at] + bytes([h[at] ^ 1]) + h[at + 1:], message="Authentication failed")


class StrayConnectionTests(unittest.TestCase):
    """A probe, a silent peer or a peer on another protocol version must not take the receiver down."""

    def test_a_junk_connection_is_ignored_and_the_real_transfer_still_works(self):
        port = free_port()
        receiver = start_receiver(port)
        with socket.create_connection(("127.0.0.1", port)) as probe:
            probe.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n" + b"x" * 40)
            probe.settimeout(5)
            try:
                probe.recv(1)
            except (socket.timeout, OSError):
                pass
        self.assertIsNone(receiver.poll(), "a junk connection ended the receiver")
        sender = run_sender(port, b"still works")
        code, out, err = finish(receiver)
        self.assertEqual((code, out, sender.returncode), (0, b"still works", 0), err)
        self.assertIn("Ignored connection", err)

    def test_a_silent_connection_times_out_and_is_ignored(self):
        port = free_port()
        receiver = start_receiver_with(port, "foxpipe.TIMEOUT = 1")
        silent = socket.create_connection(("127.0.0.1", port))
        try:
            import time
            time.sleep(2.5)
            self.assertIsNone(receiver.poll(), "a silent connection ended the receiver")
        finally:
            silent.close()
        sender = run_sender(port, b"after the silence")
        code, out, err = finish(receiver)
        self.assertEqual((code, out, sender.returncode), (0, b"after the silence", 0), err)

    def test_a_peer_on_another_protocol_version_is_reported_and_ignored(self):
        port = free_port()
        receiver = start_receiver(port)
        old = foxpipe.MAGIC + bytes([foxpipe.VERSION - 1, 1]) + b"\0" * foxpipe.SESSION_ID_LEN
        with socket.create_connection(("127.0.0.1", port)) as peer:
            peer.sendall(old)
            peer.settimeout(5)
            try:
                peer.recv(1)
            except (socket.timeout, OSError):
                pass
        self.assertIsNone(receiver.poll())
        sender = run_sender(port, b"current version")
        code, out, err = finish(receiver)
        self.assertEqual((code, out, sender.returncode), (0, b"current version", 0), err)
        self.assertIn("protocol version", err)


class ReceiverLimitTests(unittest.TestCase):
    """Frames only an authenticated peer could send, aimed at the receiver's own limits."""

    def peer_session(self, flags=foxpipe.FLAG_COMPRESS, setup=None, max_gb=5):
        port = free_port()
        receiver = start_receiver_with(port, setup or "pass", max_gb=max_gb)
        return receiver, AuthenticatedPeer(port, flags=flags)

    def assert_fails(self, receiver, message):
        code, out, err = finish(receiver)
        self.assertNotEqual(code, 0, err)
        self.assertIn(message, err)
        return out

    def test_a_frame_larger_than_the_maximum_is_refused(self):
        receiver, peer = self.peer_session()
        peer.send_raw((foxpipe.MAX_CHUNK + 1).to_bytes(4, "big"))
        self.assert_fails(receiver, "Invalid size")
        peer.close()

    def test_a_frame_too_short_to_hold_anything_is_refused(self):
        for length in (0, 1, foxpipe.MIN_FRAME - 1):
            with self.subTest(length=length):
                receiver, peer = self.peer_session()
                peer.send_raw(length.to_bytes(4, "big"))
                self.assert_fails(receiver, "Invalid size")
                peer.close()

    def test_a_decompression_bomb_is_refused(self):
        receiver, peer = self.peer_session()
        bomb = zlib.compress(b"\0" * (3 * foxpipe.MAX_CHUNK), 9)
        self.assertLess(len(bomb), foxpipe.MAX_CHUNK)
        peer.send_sealed(bomb)
        out = self.assert_fails(receiver, "exceeded safe limit")
        self.assertEqual(out, b"")
        peer.close()

    def test_an_incomplete_compressed_stream_is_refused_even_with_an_authentic_end(self):
        receiver, peer = self.peer_session()
        compressor = zlib.compressobj()
        peer.send_sealed(compressor.compress(b"some data that never gets its zlib trailer" * 50))
        peer.send_sealed(b"", final=True)
        self.assert_fails(receiver, "ended early")
        peer.close()

    def test_a_final_frame_carrying_data_is_refused(self):
        receiver, peer = self.peer_session(flags=0)
        peer.send_sealed(b"smuggled", final=True)
        out = self.assert_fails(receiver, "Malformed final frame")
        self.assertEqual(out, b"")
        peer.close()

    def test_the_transfer_limit_stops_the_receiver(self):
        receiver, peer = self.peer_session(flags=0, max_gb=0.00001)  # about 10 KB
        try:
            for _ in range(10):
                peer.send_sealed(b"A" * 8000)
        except OSError:
            pass  # the receiver may already have hung up
        out = self.assert_fails(receiver, "safety limit")
        self.assertLessEqual(len(out), 8000 * 3)
        peer.close()


class ProtocolTests(unittest.TestCase):
    """The handshake and framing, driven directly over a socket pair."""

    def handshake(self, client_password, server_password, client_header, server_header):
        a, b = socket.socketpair()
        a.settimeout(10)
        b.settimeout(10)
        import threading
        results = {}

        def run(name, fn, sock, password, header):
            try:
                results[name] = fn(sock, password, header)
            except Exception as exc:
                results[name] = exc

        threads = [threading.Thread(target=run, args=("client", foxpipe.handshake_client, a, client_password, client_header)),
                   threading.Thread(target=run, args=("server", foxpipe.handshake_server, b, server_password, server_header))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
        a.close()
        b.close()
        return results["client"], results["server"]

    HEADER = foxpipe.MAGIC + bytes([foxpipe.VERSION, 1]) + b"\x01" * foxpipe.SESSION_ID_LEN

    def test_matching_peers_share_a_working_key(self):
        client, server = self.handshake("pw", "pw", self.HEADER, self.HEADER)
        sealed = foxpipe.seal_frame(client, 0, b"hello")
        self.assertEqual(foxpipe.open_frame(server, 0, sealed), (False, b"hello"))

    def test_different_passwords_fail_on_both_sides(self):
        client, server = self.handshake("one", "two", self.HEADER, self.HEADER)
        self.assertIsInstance(client, ConnectionError)
        self.assertIsInstance(server, ConnectionError)

    def test_different_headers_fail_on_both_sides(self):
        other = foxpipe.MAGIC + bytes([foxpipe.VERSION, 0]) + b"\x01" * foxpipe.SESSION_ID_LEN
        client, server = self.handshake("pw", "pw", self.HEADER, other)
        self.assertIsInstance(client, ConnectionError)
        self.assertIsInstance(server, ConnectionError)

    def test_a_frame_only_opens_at_its_own_position(self):
        client, server = self.handshake("pw", "pw", self.HEADER, self.HEADER)
        sealed = foxpipe.seal_frame(client, 5, b"data")
        self.assertEqual(foxpipe.open_frame(server, 5, sealed), (False, b"data"))
        for wrong in (0, 4, 6):
            with self.subTest(position=wrong):
                with self.assertRaises(foxpipe.InvalidTag):
                    foxpipe.open_frame(server, wrong, sealed)

    def test_any_modified_frame_is_rejected(self):
        client, server = self.handshake("pw", "pw", self.HEADER, self.HEADER)
        sealed = foxpipe.seal_frame(client, 0, b"some payload")
        for index in range(len(sealed)):
            damaged = bytearray(sealed)
            damaged[index] ^= 1
            with self.assertRaises(foxpipe.InvalidTag):
                foxpipe.open_frame(server, 0, bytes(damaged))

    def test_the_final_marker_is_authenticated_and_distinct(self):
        client, server = self.handshake("pw", "pw", self.HEADER, self.HEADER)
        self.assertEqual(foxpipe.open_frame(server, 3, foxpipe.seal_frame(client, 3, b"", final=True)), (True, b""))
        self.assertEqual(foxpipe.open_frame(server, 3, foxpipe.seal_frame(client, 3, b"")), (False, b""))

    def test_an_unknown_frame_type_is_refused(self):
        client, server = self.handshake("pw", "pw", self.HEADER, self.HEADER)
        forged = client.encrypt(foxpipe._nonce(0), bytes([7]) + b"x", None)
        with self.assertRaises(ValueError):
            foxpipe.open_frame(server, 0, forged)

    def test_frame_overhead_is_one_type_byte_plus_the_tag(self):
        client, _ = self.handshake("pw", "pw", self.HEADER, self.HEADER)
        self.assertEqual(len(foxpipe.seal_frame(client, 0, b"x" * 100)), 100 + 1 + foxpipe.TAG_LEN)


class ReleaseConsistencyTests(unittest.TestCase):
    """Cheap guards against shipping with mismatched version strings or docs."""

    def read(self, name):
        with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
            return handle.read()

    def test_version_strings_agree(self):
        declared = re.search(r'^version\s*=\s*"([^"]+)"', self.read("pyproject.toml"), re.M).group(1)
        self.assertEqual(foxpipe.TOOL_VERSION, declared)
        self.assertIn("FoxPipe v" + declared, self.read("foxpipe.py").split("\n\n")[0] + self.read("foxpipe.py")[:200])
        self.assertIn("FoxPipe v" + declared, self.read("README.md").splitlines()[0])
        self.assertRegex(self.read("CHANGELOG.md"), r"(?m)^## \[%s\]" % re.escape(declared))

    def test_version_flag_reports_the_tool_version(self):
        result = subprocess.run([sys.executable, FOXPIPE, "--version"], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0)
        self.assertIn(foxpipe.TOOL_VERSION, result.stdout + result.stderr)

    def test_missing_arguments_are_a_usage_error(self):
        result = subprocess.run([sys.executable, FOXPIPE, "send"], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
