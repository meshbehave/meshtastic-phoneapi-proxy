#!/usr/bin/env python3
"""Acceptance checks A1-A7 for phoneapi-proxy against a real (or simulated) meshtasticd.

Prints PASS, FAIL or SKIP per item and exits 1 if any item failed. Rerunnable: every item opens
and closes its own connections.

A1 uses the official `meshtastic` Python package. Everything else uses raw sockets.

Checks that need the proxy host or the daemon log take a shell command, so the script does not
care whether the logs live in a file, a container or behind ssh:

  --proxy-log-cmd   prints the proxy's stderr, for example "ssh HOST tail -n 500 /path/proxy.log"
  --daemon-log-cmd  prints meshtasticd's log, for example "ssh HOST docker logs NAME 2>&1"
  --upstream-ss-cmd prints `ss -tn` lines for the proxy's upstream connection (optional)

Without a command, the part of the item that needs it is reported as SKIP, never as PASS.
A7 only makes sense when the proxy runs with --idle-timeout-secs 5 (see --idle-secs).
"""

import argparse
import os
import random
import re
import select
import shlex
import socket
import struct
import subprocess
import sys
import time

WAKE = b"\xc3" * 32
BROADCAST = 0xFFFFFFFF


# ---- protobuf, by hand ---------------------------------------------------------------------


def varint(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def vf(num, v):
    return varint(num << 3) + varint(v)


def ld(num, inner):
    return varint(num << 3 | 2) + varint(len(inner)) + inner


def fx32(num, v):
    return varint(num << 3 | 5) + struct.pack("<I", v)


def walk(buf):
    """Yield (field number, wire type, value) and stop quietly at a malformed tail."""
    i = 0
    while i < len(buf):
        key, i = _read_varint(buf, i)
        if key is None:
            return
        num, wire = key >> 3, key & 7
        if wire == 0:
            v, i = _read_varint(buf, i)
            if v is None:
                return
        elif wire == 2:
            n, i = _read_varint(buf, i)
            if n is None or i + n > len(buf):
                return
            v, i = buf[i : i + n], i + n
        elif wire == 5:
            v, i = buf[i : i + 4], i + 4
        elif wire == 1:
            v, i = buf[i : i + 8], i + 8
        else:
            return
        yield num, wire, v


def _read_varint(buf, i):
    v = shift = 0
    while i < len(buf) and shift < 70:
        b = buf[i]
        i += 1
        v |= (b & 0x7F) << shift
        if not b & 0x80:
            return v, i
        shift += 7
    return None, i


def first_field(payload):
    for num, _wire, v in walk(payload):
        return num, v
    return None, None


def to_want_config(n):
    return vf(3, n)


def to_heartbeat(nonce):
    return ld(7, vf(1, nonce) if nonce else b"")


def to_text(dest, packet_id, text):
    data = vf(1, 1) + ld(2, text.encode())  # portnum TEXT_MESSAGE_APP, payload
    packet = fx32(2, dest) + ld(4, data) + fx32(6, packet_id)
    return ld(1, packet)


class From:
    """A decoded FromRadio frame: just the kind this script cares about."""

    NAMES = {2: "packet", 3: "my_info", 4: "node_info", 5: "config", 6: "module_config",
             7: "config_complete", 10: "channel", 11: "queue_status"}

    def __init__(self, payload):
        self.payload = payload
        self.num, self.value = first_field(payload)

    @property
    def name(self):
        return self.NAMES.get(self.num, f"field{self.num}")

    @property
    def config_complete(self):
        return self.value if self.num == 7 else None

    @property
    def queue_status_id(self):
        if self.num != 11:
            return None
        for n, _w, v in walk(self.value):
            if n == 4:
                return v
        return 0

    @property
    def my_node_num(self):
        if self.num != 3:
            return None
        for n, _w, v in walk(self.value):
            if n == 1:
                return v
        return None


# ---- raw client ----------------------------------------------------------------------------


class Raw:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=5)
        self.sock.setblocking(False)
        self.buf = b""
        self.eof = False

    def send(self, payload, wake=True):
        data = (WAKE if wake else b"") + b"\x94\xc3" + struct.pack(">H", len(payload)) + payload
        self.sock.setblocking(True)
        try:
            self.sock.sendall(data)
        finally:
            self.sock.setblocking(False)

    def _fill(self, timeout):
        if self.eof:
            return False
        ready, _, _ = select.select([self.sock], [], [], max(timeout, 0))
        if not ready:
            return False
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return False
        except OSError:
            self.eof = True
            return False
        if not chunk:
            self.eof = True
            return False
        self.buf += chunk
        return True

    def frame(self, timeout):
        """Return the next From frame, or None on timeout or EOF (check .eof)."""
        deadline = time.monotonic() + timeout
        while True:
            while len(self.buf) >= 4 and self.buf[:2] != b"\x94\xc3":
                self.buf = self.buf[1:]
            if len(self.buf) >= 4:
                n = struct.unpack(">H", self.buf[2:4])[0]
                if len(self.buf) >= 4 + n:
                    payload, self.buf = self.buf[4 : 4 + n], self.buf[4 + n :]
                    return From(payload)
            left = deadline - time.monotonic()
            if left <= 0 or self.eof:
                return None
            self._fill(left)

    def drain(self, quiet=0.5):
        """Read frames until nothing arrives for `quiet` seconds. Returns (frames, eof)."""
        frames = []
        while True:
            f = self.frame(quiet)
            if f is None:
                return frames, self.eof
            frames.append(f)

    def handshake(self, nonce, timeout=15):
        """Send want_config_id and read to config_complete_id. Returns the frames, or raises."""
        self.send(to_want_config(nonce))
        frames = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            f = self.frame(deadline - time.monotonic())
            if f is None:
                break
            frames.append(f)
            if f.config_complete == nonce:
                return frames
        kinds = [f.name for f in frames]
        raise Failure(f"handshake {nonce} did not finish (eof={self.eof}) after {kinds}")

    def wait_eof(self, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not self.eof:
            self.frame(min(0.5, deadline - time.monotonic()))
        return self.eof

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class Failure(Exception):
    pass


class Skip(Exception):
    pass


def expect(cond, msg):
    if not cond:
        raise Failure(msg)


# ---- environment ---------------------------------------------------------------------------


class Env:
    def __init__(self, args):
        self.host = args.host
        self.rw = args.rw_port
        self.ro = args.ro_port
        self.args = args

    def raw(self, port):
        return Raw(self.host, port)

    def sh(self, cmd):
        if not cmd:
            return None
        out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise Failure(f"command failed ({out.returncode}): {cmd}: {out.stderr.strip()[:200]}")
        return out.stdout

    def proxy_log(self):
        return self.sh(self.args.proxy_log_cmd)

    def daemon_log(self):
        return self.sh(self.args.daemon_log_cmd)


def settle():
    time.sleep(0.4)


# ---- items ---------------------------------------------------------------------------------


def a1(env):
    """An RO handshake does not kick the RW client."""
    try:
        from meshtastic.tcp_interface import TCPInterface
    except ImportError as e:
        raise Skip(f"meshtastic package not importable: {e}")

    rw = ro = None
    raw_rw = raw_ro = None
    try:
        rw = TCPInterface(env.host, portNumber=env.rw, timeout=30)
        expect(rw.myInfo is not None, "RW TCPInterface finished without my_info")
        before = len(rw.nodes or {})

        ro = TCPInterface(env.host, portNumber=env.ro, timeout=30)
        expect(ro.myInfo is not None, "RO TCPInterface finished without my_info")

        time.sleep(2)
        expect(rw.isConnected.is_set(), "RW TCPInterface was disconnected by the RO handshake")
        rw.sendHeartbeat()
        time.sleep(1)
        expect(rw.isConnected.is_set(), "RW TCPInterface dropped after a heartbeat")
        expect(len(rw.nodes or {}) >= before, "RW lost nodes")
        ro.close()
        ro = None
        # TCPInterface reconnects by itself, which would take the seat back from the raw client.
        rw.close()
        rw = None

        # The same check on raw sockets, where an EOF and leaked dump frames are visible.
        raw_rw = env.raw(env.rw)
        raw_rw.handshake(1)
        raw_ro = env.raw(env.ro)
        raw_ro.handshake(69421)
        raw_ro2 = env.raw(env.ro)
        raw_ro2.handshake(31337)
        frames, eof = raw_rw.drain(1.0)
        expect(not eof, "raw RW socket got EOF after RO handshakes")
        leaked = [f.name for f in frames if f.num in (3, 4, 5, 6, 10) or f.config_complete]
        expect(not leaked, f"RW saw frames from an RO dump: {leaked}")
        raw_rw.send(to_heartbeat(7))
        hb = raw_rw.frame(3)
        expect(hb is not None and hb.num == 11, "RW stopped answering after RO handshakes")
        raw_ro2.close()
        return "TCPInterface on RO completed; RW stayed up, no EOF, no leaked dump frames"
    finally:
        for c in (rw, ro):
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass
        for c in (raw_rw, raw_ro):
            if c is not None:
                c.close()


def a2(env):
    """A second RW client force-closes the first."""
    ss_before = env.sh(env.args.upstream_ss_cmd)
    log_before = env.proxy_log()
    first = env.raw(env.rw)
    first.handshake(1)
    second = env.raw(env.rw)
    try:
        expect(first.wait_eof(5), "the first RW client did not get EOF")
        second.handshake(2)
        notes = ["first got EOF, second completed its handshake"]
        log = env.proxy_log()
        if log is None:
            notes.append("log check SKIP (no --proxy-log-cmd)")
        else:
            expect("Force close previous TCP connection" in log,
                   "proxy log has no 'Force close previous TCP connection'")
            if log_before is not None:
                up_before = log_before.count("upstream up")
                expect(log.count("upstream up") == up_before,
                       "the proxy reconnected upstream during the takeover")
            notes.append("log has the force-close line, no upstream reconnect")
        ss_after = env.sh(env.args.upstream_ss_cmd)
        if ss_after is None:
            notes.append("upstream local port check SKIP (no --upstream-ss-cmd)")
        else:
            expect(ss_before == ss_after and ss_after.strip(),
                   f"upstream socket changed: {ss_before!r} -> {ss_after!r}")
            notes.append("upstream local port unchanged")
        return "; ".join(notes)
    finally:
        first.close()
        second.close()


def a3(env):
    """Handshake variants on both ports."""
    nonces = (69420, 69421, random.randint(100000, 4_000_000_000))
    notes = []
    for label, port in (("rw", env.rw), ("ro", env.ro)):
        for nonce in nonces:
            c = env.raw(port)
            try:
                frames = c.handshake(nonce)
            finally:
                c.close()
            last = frames[-1]
            expect(last.config_complete == nonce, f"{label} {nonce}: wrong final frame")
            if nonce == 69421:
                expect(not any(f.num == 5 for f in frames),
                       f"{label} 69421: dump contains config frames")
            else:
                expect(any(f.num == 5 for f in frames), f"{label} {nonce}: dump has no config frame")
            notes.append(f"{label}:{nonce}={len(frames)}f")
            settle()
    return " ".join(notes)


def a4(env):
    """While X handshakes, ready client Y receives no my_info or config frames."""
    y = env.raw(env.ro)
    y_rw = env.raw(env.rw)
    x = None
    try:
        y.handshake(1)
        y_rw.handshake(1)
        y.drain(0.5)
        y_rw.drain(0.5)
        for nonce in (69420, 31337, 69420):
            x = env.raw(env.ro)
            x.handshake(nonce)
            x.close()
            x = None
        for label, client in (("ro", y), ("rw", y_rw)):
            frames, eof = client.drain(1.0)
            expect(not eof, f"ready {label} client Y was closed")
            bad = [f.name for f in frames if f.num in (3, 5, 6, 10) or f.config_complete]
            expect(not bad, f"ready {label} client Y received dump frames: {bad}")
        return "ready RO and RW clients saw no my_info/config/channel/config_complete during 3 dumps"
    finally:
        y.close()
        y_rw.close()
        if x is not None:
            x.close()


def a5(env):
    """Heartbeat nonce 0 gets a queueStatus with mesh_packet_id 0 within 2 s."""
    notes = []
    for label, port in (("rw", env.rw), ("ro", env.ro)):
        c = env.raw(port)
        try:
            c.handshake(1)
            c.drain(0.5)
            t0 = time.monotonic()
            c.send(to_heartbeat(0))
            deadline = t0 + 2.0
            got = None
            while time.monotonic() < deadline:
                f = c.frame(deadline - time.monotonic())
                if f is None:
                    break
                if f.num == 11:
                    got = f
                    break
            expect(got is not None, f"{label}: no queueStatus within 2 s")
            expect(got.queue_status_id == 0, f"{label}: queueStatus mesh_packet_id={got.queue_status_id}")
            notes.append(f"{label}={time.monotonic() - t0:.2f}s")
        finally:
            c.close()
    return "queueStatus id 0 in " + " ".join(notes)


def _hex_forms(packet_id):
    return (f"0x{packet_id:x}", f"id={packet_id}", f"0x{packet_id:08x}")


def _daemon_mentions(env, packet_id, phrase=None):
    """Does a daemon log line mention the packet id (and the phrase, when given)?"""
    log = env.daemon_log()
    if log is None:
        return None
    forms = _hex_forms(packet_id)
    return any(
        any(f in line for f in forms) and (phrase is None or phrase in line)
        for line in log.splitlines()
    )


def a6(env):
    """RO cannot transmit. The same text on RW is sent."""
    if not env.args.daemon_log_cmd:
        raise Skip("needs --daemon-log-cmd to see whether the daemon sent the packet")
    text = "phoneapi-proxy A6 check"
    rw = env.raw(env.rw)
    ro = env.raw(env.ro)
    try:
        frames = rw.handshake(1)
        my_num = next((f.my_node_num for f in frames if f.my_node_num), None)
        expect(my_num, "no my_node_num in the RW dump")
        dest = int(env.args.a6_dest, 0) if env.args.a6_dest else my_num
        ro.handshake(1)
        rw.drain(0.5)
        ro.drain(0.5)

        ro_id = random.randint(0x10000000, 0x7FFFFFFF)
        ro.send(to_text(dest, ro_id, text))
        seen = []
        end = time.monotonic() + 4
        while time.monotonic() < end:
            f = ro.frame(end - time.monotonic())
            if f is not None:
                seen.append(f)
        expect(not any(f.queue_status_id == ro_id for f in seen),
               "RO got a queueStatus for its text")
        expect(not any(f.queue_status_id == ro_id for f in rw.drain(0.5)[0]),
               "RW got a queueStatus for the RO text")
        sent = _daemon_mentions(env, ro_id)
        expect(sent is False, f"the daemon log mentions the RO packet id 0x{ro_id:x}")

        rw_id = random.randint(0x10000000, 0x7FFFFFFF)
        rw.send(to_text(dest, rw_id, text))
        got_qs = False
        end = time.monotonic() + 6
        while time.monotonic() < end and not got_qs:
            f = rw.frame(end - time.monotonic())
            got_qs = f is not None and f.queue_status_id == rw_id
        time.sleep(1.5)
        sent = _daemon_mentions(env, rw_id, "PACKET FROM PHONE")
        expect(sent, f"the daemon log has no 'PACKET FROM PHONE' line for the RW packet id 0x{rw_id:x}")
        where = "own node" if not env.args.a6_dest else "the --a6-dest node"
        return (f"RO text to {where}: no queueStatus, id not in daemon log; "
                f"RW text: queueStatus={'yes' if got_qs else 'no'}, daemon logged it as PACKET FROM PHONE")
    finally:
        rw.close()
        ro.close()


def a7(env):
    """Idle: a silent client is closed and a heartbeating client survives 20 s."""
    idle = env.args.idle_secs
    silent_ro = env.raw(env.ro)
    silent_rw = env.raw(env.rw)
    beat_ro = env.raw(env.ro)
    try:
        silent_ro.handshake(1)
        beat_ro.handshake(1)
        beat_ro.drain(0.3)
        t0 = time.monotonic()
        closed_at = None
        next_beat = t0
        while time.monotonic() - t0 < 20:
            if time.monotonic() >= next_beat:
                beat_ro.send(to_heartbeat(0))
                next_beat += 2
            silent_ro.frame(0.2)
            beat_ro.frame(0.05)
            if silent_ro.eof and closed_at is None:
                closed_at = time.monotonic() - t0
            expect(not beat_ro.eof, f"heartbeating client closed at {time.monotonic() - t0:.1f}s")
        expect(closed_at is not None, f"silent client still open after 20 s (proxy idle timeout {idle}s?)")
        expect(closed_at <= idle + 8, f"silent client closed late, at {closed_at:.1f}s")
        # silent_rw connected and never sent a frame, so it is silent too.
        expect(silent_rw.wait_eof(3), "silent RW client (no frames at all) was not closed")
        return f"silent client closed at {closed_at:.1f}s; heartbeating client alive for 20 s"
    finally:
        for c in (silent_ro, silent_rw, beat_ro):
            if c is not None:
                c.close()


ITEMS = [
    ("A1", "RO handshake does not kick the RW client", a1),
    ("A2", "second RW client force-closes the first", a2),
    ("A3", "handshake variants 69420 / 69421 / random", a3),
    ("A4", "dump isolation", a4),
    ("A5", "heartbeat gets queueStatus id 0", a5),
    ("A6", "RO cannot transmit", a6),
    ("A7", "idle timeout", a7),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--rw-port", type=int, default=4403)
    ap.add_argument("--ro-port", type=int, default=4404)
    ap.add_argument("--skip", action="append", default=[], metavar="A1,A7",
                    help="items to skip, comma separated, repeatable")
    ap.add_argument("--only", action="append", default=[], metavar="A1,A7",
                    help="run only these items")
    ap.add_argument("--proxy-log-cmd", help="shell command that prints the proxy log")
    ap.add_argument("--daemon-log-cmd", help="shell command that prints the meshtasticd log")
    ap.add_argument("--upstream-ss-cmd", help="shell command that prints the proxy's upstream ss lines")
    ap.add_argument("--a6-dest", help="destination node num for A6 (default: the node itself)")
    ap.add_argument("--idle-secs", type=int, default=5,
                    help="the proxy's --idle-timeout-secs, used by A7 (default 5)")
    args = ap.parse_args()

    skip = {s.strip().upper() for group in args.skip for s in group.split(",") if s.strip()}
    only = {s.strip().upper() for group in args.only for s in group.split(",") if s.strip()}
    env = Env(args)
    failed = 0
    for key, title, fn in ITEMS:
        if key in skip or (only and key not in only):
            print(f"SKIP {key} {title}: skipped by flag", flush=True)
            continue
        try:
            note = fn(env)
            print(f"PASS {key} {title}: {note}", flush=True)
        except Skip as e:
            print(f"SKIP {key} {title}: {e}", flush=True)
        except Failure as e:
            failed += 1
            print(f"FAIL {key} {title}: {e}", flush=True)
        except Exception as e:  # a crash is a failure, not a pass
            failed += 1
            print(f"FAIL {key} {title}: {type(e).__name__}: {e}", flush=True)
        settle()
    print(f"{'FAILED' if failed else 'OK'}: {failed} failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
