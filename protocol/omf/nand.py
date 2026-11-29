#!/usr/bin/env python3
from __future__ import annotations
from common.io import logging_enabled

from collections import deque
import ctypes.util
import hashlib
from common.textlog import event_text
import struct
import sys
import time

PAGE = 4096
OOB = 128
PAGES_PER_BLOCK = 64
SIZES = {"both": 4224, "main": 4096, "oob": 128}
SELECTORS = {"both": 0, "main": 1, "oob": 2}
VINTAGE_PAGE = 528
VINTAGE_PAGES_PER_BLOCK = 32
VINTAGE_BLOCKS = 4096


class DumpError(RuntimeError):
    pass


def is_timeout(error):
    return (getattr(error, "backend_error_code", None) in (-7, -116)
            or getattr(error, "errno", None) in (60, 110)
            or error.__class__.__name__ == "USBTimeoutError")


def encode(body):
    raw = b"\xe0\xe1\x40" + struct.pack("<H", len(body)) + body
    return b"\xff" + b"".join(bytes((253, v - 16)) if v >= 253 else bytes((v,)) for v in raw) + b"\xfe"


class Decoder:
    def __init__(self):
        self.active = self.escape = False
        self.buf = bytearray()

    def feed(self, raw):
        frames = []
        for v in raw:
            if not self.active:
                if v == 255:
                    self.active = True
                continue
            if self.escape:
                if v not in (237, 238, 239):
                    raise DumpError("invalid wire escape")
                self.buf.append(v + 16)
                self.escape = False
            elif v == 253:
                self.escape = True
            elif v == 255:
                raise DumpError("unexpected frame start")
            elif v == 254:
                if len(self.buf) < 5:
                    raise DumpError("short wire frame")
                n = int.from_bytes(self.buf[3:5], "little")
                if n != len(self.buf) - 5 or n > 2048:
                    raise DumpError("wire body length mismatch")
                frames.append((bytes(self.buf[:3]), bytes(self.buf[5:])))
                self.buf.clear()
                self.active = False
            else:
                self.buf.append(v)
            if len(self.buf) > 2053:
                raise DumpError("wire buffer exceeds diagnostic frame size")
        return frames


def backend():
    import usb.backend.libusb1
    found = usb.backend.libusb1.get_backend()
    if found:
        return found, "PyUSB libusb1"
    for candidate in [
            ctypes.util.find_library("usb-1.0"), "/opt/homebrew/lib/libusb-1.0.dylib",
            "/usr/local/lib/libusb-1.0.dylib"]:
        if candidate:
            try:
                found = usb.backend.libusb1.get_backend(find_library=lambda _, p=candidate: p)
                if found:
                    return found, candidate
            except (OSError, ValueError):
                pass
    if sys.platform == "win32":
        import usb.backend.libusb0
        found = usb.backend.libusb0.get_backend()
        if found:
            return found, "libusb0/libusb-win32"
    raise DumpError("PyUSB backend unavailable; install system libusb and a suitable USB driver")


def candidates(raw):
    if len(raw) < 9 or raw[:2] != b"\x09\x02" or int.from_bytes(raw[2:4], "little") != len(raw):
        raise DumpError("invalid configuration descriptor")
    interfaces, current, pos = {}, None, 0
    while pos < len(raw):
        n, typ = raw[pos:pos + 2]
        if n < 2 or pos + n > len(raw):
            raise DumpError("invalid USB descriptor length")
        d = raw[pos:pos + n]
        if typ == 4 and n >= 9:
            current = {"number": d[2], "alt": d[3], "class": d[5], "eps": [], "modes": []}
            interfaces[(d[2], d[3])] = current
        elif current is not None:
            if typ == 5 and n >= 7:
                current["eps"].append((d[2], d[3] & 3))
            elif typ == 0x24 and n == 5 and d[2] == 6:
                current["union"] = list(d[3:5])
            elif typ == 0x44 and n >= 4 and d[2] == 0x11:
                current["modes"] += list(d[4:])
        pos += n
    found = []
    for (number, alt), control in interfaces.items():
        union = control.get("union", [])
        if alt or 192 not in control["modes"] or len(union) != 2 or union[0] != number:
            continue
        data = interfaces.get((union[1], 0), {})
        ints = [e for e, kind in control["eps"] if kind == 3 and e & 128]
        ins = [e for e, kind in data.get("eps", []) if kind == 2 and e & 128]
        outs = [e for e, kind in data.get("eps", []) if kind == 2 and not e & 128]
        if len(ints) == len(ins) == len(outs) == 1 and data.get("class") == 10:
            found.append({"control": number, "data": union[1], "interrupt": ints[0],
                          "in": ins[0], "out": outs[0]})
    return found


class Log:
    def __init__(self, root, trace):
        self.events = ((root / "events.log").open("a", encoding="utf-8", buffering=65536)
                       if logging_enabled() or trace else None)
        self.rx = (root / "wire-in.bin").open("ab", buffering=1048576) if trace else None
        self.tx = (root / "wire-out.bin").open("ab", buffering=1048576) if trace else None

    def add(self, event, **fields):
        if self.events:
            self.events.write(event_text(event, fields))

    def close(self):
        for f in (self.events, self.rx, self.tx):
            if f:
                f.close()


class Link:
    def __init__(self, args, log):
        self.args, self.log = args, log
        self.dev = None
        self.c = None
        self.claimed = []
        self.linked = self.activated = False
        self.decoder, self.pending = Decoder(), deque()
        self.cleanup_errors = []
        self.identity = None

    def control(self, bm, req, value, index, data):
        self.log.add('control_request', bm=bm, request=req, value=value, index=index,
                     data=None if isinstance(data, int) else bytes(data).hex())
        answer = self.dev.ctrl_transfer(bm, req, value, index, data, timeout=self.args.timeout)
        self.log.add("control_response", bm=bm, request=req, value=value, index=index,
                     answer=bytes(answer).hex() if bm & 128 else int(answer))
        if bm & 128:
            return bytes(answer)
        if int(answer) != len(data):
            raise DumpError("short control transfer")
        return int(answer)

    def read(self, endpoint, size, timeout):
        try:
            raw = bytes(self.dev.read(endpoint, size, timeout=max(1, timeout)))
            self.log.add('nand_rx', endpoint=endpoint, raw_hex=raw.hex())
            return raw
        except Exception as error:
            if is_timeout(error):
                return b""
            raise

    def drain(self):
        for _ in range(16):
            if not self.read(self.c["interrupt"], 512, 20):
                return
        raise DumpError("interrupt endpoint did not become idle")

    def ack(self, label):
        end, buf = time.perf_counter() + self.args.timeout / 1000, bytearray()
        while time.perf_counter() < end:
            buf.extend(self.read(self.c["interrupt"], 512, 200))
            while len(buf) >= 8:
                if buf[0] not in (0xa1, 0xc1):
                    del buf[0]
                    continue
                n = 8 + int.from_bytes(buf[6:8], "little")
                if n > 4096:
                    raise DumpError("invalid USB notification")
                if len(buf) < n:
                    break
                item = bytes(buf[:n])
                del buf[:n]
                if len(item) == 8 and item[:2] == b"\xc1\x31" and int.from_bytes(item[4:6], "little") == self.c["control"]:
                    ok = int.from_bytes(item[2:4], "little") != 0
                    self.log.add("ack", label=label, success=ok, raw=item.hex())
                    if not ok:
                        raise DumpError(label + " refused")
                    return
        raise TimeoutError(label + " acknowledgement timeout")

    def open(self):
        from common.cli import require_usb_ids
        require_usb_ids(self.args)
        import usb.core
        import usb.util
        b, label = backend()
        devices = list(usb.core.find(find_all=True, idVendor=self.args.vid,
                                    idProduct=self.args.pid, backend=b) or [])
        if len(devices) != 1:
            raise DumpError(f"expected one NEC device, found {len(devices)}")
        self.dev = devices[0]
        head = self.control(0x80, 6, 0x100, 0, 18)
        config = self.control(0x80, 8, 0, 0, 1)
        if config == b"\x00":
            raise DumpError("USB device is unconfigured")
        options = []
        for i in range(head[17]):
            h = self.control(0x80, 6, 0x200 | i, 0, 9)
            raw = self.control(0x80, 6, 0x200 | i, 0, int.from_bytes(h[2:4], "little"))
            if raw[5:6] == config:
                options = candidates(raw)
        self.c = next((c for c in options if c["control"] == self.args.interface), None)
        if self.c is None:
            raise DumpError("requested interface lacks a unique OMF C0 data pair")
        serial = usb.util.get_string(self.dev, head[16]) if head[16] else None
        self.identity = {"vid": self.dev.idVendor, "pid": self.dev.idProduct,
                         "serial_sha256": hashlib.sha256(serial.encode()).hexdigest() if serial else None}
        self.log.add("device", identity=self.identity, backend=label, endpoints=self.c)
        modes = self.control(0xc1, 0x61, 0, self.c["control"], 64)
        if not modes or modes[0] != len(modes) or 192 not in modes[1:]:
            raise DumpError("live capability query did not confirm C0")
        for i in (self.c["control"], self.c["data"]):
            usb.util.claim_interface(self.dev, i)
            self.claimed.append(i)
            if self.control(0x81, 10, 0, i, 1) != b"\x00":
                raise DumpError("only active alternate0 is supported")
        self.drain()
        self.control(0x41, 0x62, 0, self.c["control"], b"\x02\xc0")
        self.ack("link")
        self.linked = True
        self.drain()
        self.control(0x41, 0x60, 192, self.c["control"], b"")
        self.ack("activate")
        self.activated = True

    def next_frame(self, deadline):
        while True:
            if self.pending:
                return self.pending.popleft()
            left = deadline - time.perf_counter()
            if left <= 0:
                raise TimeoutError("NAND page response timeout")
            raw = self.read(self.c["in"], 16384, min(500, int(left * 1000)))
            if raw:
                if self.log.rx:
                    self.log.rx.write(raw)
                self.pending.extend(self.decoder.feed(raw))

    def page(self, absolute, command, area, cor, *, vintage=None):
        use_vintage = bool(getattr(self.args, "vintage", False)) if vintage is None else bool(vintage)
        if use_vintage:
            if command != 0x13 or area != "both" or not 0 <= absolute < VINTAGE_BLOCKS * VINTAGE_PAGES_PER_BLOCK:
                raise DumpError("vintage NAND read only allows 4F/13 combined pages within 0..4095 blocks x 32 pages")
            block, page = divmod(absolute, VINTAGE_PAGES_PER_BLOCK)
            body = bytes((cor, 0x10, 0x4f, 0x13)) + struct.pack("<HB", block, page)
            wire = encode(body)
            if self.log.tx:
                self.log.tx.write(wire)
            self.log.add('nand_tx', endpoint=self.c['out'], wire_hex=wire.hex())
            started = time.perf_counter()
            if self.dev.write(self.c["out"], wire, timeout=self.args.timeout) != len(wire):
                raise DumpError("short read-request write")
            deadline = started + self.args.page_timeout
            while True:
                route, packet = self.next_frame(deadline)
                if route == b"\xe1\xe0\x40" and packet[:1] == bytes((cor,)):
                    break
                self.log.add("other_frame", route=route.hex(), body=packet.hex())
            if len(packet) < 6 or packet[2:4] != b"\xcf\x13":
                raise DumpError("unexpected correlated NAND reply")
            state = packet[4:6]
            if state != b"\x00\x00":
                raise DumpError("NAND read rejected, status=" + state.hex())
            if packet[1] != 0x10:
                raise DumpError("NAND fragment sequence mismatch")
            if len(packet) != 6 + VINTAGE_PAGE:
                raise DumpError(f"NAND fragment length mismatch: {len(packet)} != {6 + VINTAGE_PAGE}")
            data = packet[6:]
            return bytes(data), {"page": absolute, "block": block, "page_in_block": page,
                                 "correlation": cor, "status_hex": "0000",
                                 "replacement_block_hex": None,
                                 "sha256": hashlib.sha256(data).hexdigest(),
                                 "read_seconds": time.perf_counter() - started}
        if command not in (0x13, 0x40) or area not in SIZES or not 0 <= absolute < 4096 * 64:
            raise DumpError("request outside read-page allowlist")
        block, page = divmod(absolute, 64)
        body = bytes((cor, 0x10, 0x4f, command)) + struct.pack("<HBB", block, page, SELECTORS[area])
        wire = encode(body)
        if self.log.tx:
            self.log.tx.write(wire)
        self.log.add('nand_tx', endpoint=self.c['out'], wire_hex=wire.hex())
        started = time.perf_counter()
        if self.dev.write(self.c["out"], wire, timeout=self.args.timeout) != len(wire):
            raise DumpError("short read-request write")
        size, chunk, header = SIZES[area], 2042 if command == 0x13 else 2040, 6 if command == 0x13 else 8
        count = (size + chunk - 1) // chunk
        data, status, replacement = bytearray(), None, None
        deadline = started + self.args.page_timeout
        for index in range(count):
            while True:
                route, packet = self.next_frame(deadline)
                if route == b"\xe1\xe0\x40" and packet[:1] == bytes((cor,)):
                    break
                self.log.add("other_frame", route=route.hex(), body=packet.hex())
            if len(packet) < 6 or packet[2:4] != bytes((0xcf, command)):
                raise DumpError("unexpected correlated NAND reply")
            state = packet[4:6]
            if state not in ((b"\x00\x00",) if command == 0x13 else (b"\x00\x00", b"\x01\x00")):
                raise DumpError("NAND read rejected, status=" + state.hex())
            if packet[1] != (count << 4) | index:
                raise DumpError("NAND fragment sequence mismatch")
            expected = min(chunk, size - len(data))
            if len(packet) != header + expected:
                raise DumpError(f"NAND fragment length mismatch: {len(packet)} != {header + expected}")
            mapping = packet[6:8] if command == 0x40 else None
            if index and (state != status or mapping != replacement):
                raise DumpError("inconsistent fragment status/mapping")
            status, replacement = state, mapping
            data.extend(packet[header:])
        return bytes(data), {"page": absolute, "block": block, "page_in_block": page,
                             "correlation": cor, "status_hex": status.hex(),
                             "replacement_block_hex": replacement.hex() if replacement else None,
                             "sha256": hashlib.sha256(data).hexdigest(),
                             "read_seconds": time.perf_counter() - started}

    def close(self):
        import usb.util
        if self.dev is None:
            return
        for req, label in ([(0x60, "deactivate")] if self.activated else []) + ([(0x63, "close-link")] if self.linked else []):
            try:
                self.drain()
                self.control(0x41, req, 0, self.c["control"], b"")
                self.ack(label)
            except Exception as error:
                self.cleanup_errors.append(label + ": " + repr(error))
        for i in reversed(self.claimed):
            try:
                usb.util.release_interface(self.dev, i)
            except Exception as error:
                self.cleanup_errors.append(repr(error))
        try:
            usb.util.dispose_resources(self.dev)
        except Exception as error:
            self.cleanup_errors.append(repr(error))
        self.log.add("cleanup", errors=self.cleanup_errors)
        self.dev = None
