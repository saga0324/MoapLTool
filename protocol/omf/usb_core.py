#!/usr/bin/env python3
from __future__ import annotations

import ctypes.util
import hashlib
import queue
import struct
import sys
import threading
import time
from typing import Any

GET_DESCRIPTOR = 0x06


class OMFTransportError(RuntimeError):
    pass


def is_timeout(error: Exception) -> bool:
    return (getattr(error, "backend_error_code", None) in (-7, -116)
            or getattr(error, "errno", None) in (60, 110)
            or error.__class__.__name__ == "USBTimeoutError")




def find_libusb():
    try:
        import usb.backend.libusb1 as libusb1
    except ImportError as e:
        raise SystemExit("PyUSB is required: python3 -m pip install pyusb") from e
    backend = libusb1.get_backend()
    if backend:
        return backend, "PyUSB libusb1"
    candidates = [
        "/opt/homebrew/lib/libusb-1.0.dylib",
        "/usr/local/lib/libusb-1.0.dylib",
        ctypes.util.find_library("usb-1.0"),
    ]
    seen = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        try:
            backend = libusb1.get_backend(find_library=lambda _, lib=candidate: lib)
        except (OSError, ValueError):
            backend = None
        if backend:
            return backend, candidate
    if sys.platform == "win32":
        import usb.backend.libusb0 as libusb0
        backend = libusb0.get_backend()
        if backend:
            return backend, "PyUSB libusb0 (libusb-win32)"
    raise SystemExit(
        "PyUSB backend unavailable; install system libusb and a suitable USB driver. "
        "On macOS: brew install libusb"
    )


def parse_descriptors(raw: bytes) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    interfaces: dict[str, dict[str, Any]] = {}
    current = None
    iads = []
    if len(raw) < 9 or raw[:2] != b"\x09\x02" or int.from_bytes(raw[2:4], "little") != len(raw):
        raise OMFTransportError("invalid or truncated configuration descriptor")
    i = 0
    while i + 2 <= len(raw):
        n, typ = raw[i], raw[i + 1]
        if n < 2 or i + n > len(raw):
            raise OMFTransportError(f"invalid descriptor length at offset {i}")
        b = raw[i : i + n]
        row = {"offset": i, "type": typ, "length": n, "hex": b.hex()}
        if typ == 4 and n >= 9:
            num, alt, eps = b[2], b[3], b[4]
            current = f"{num}:{alt}"
            if current in interfaces:
                raise OMFTransportError(f"duplicate interface alternate {current}")
            interfaces[current] = {
                "interface": num,
                "alternate": alt,
                "class": b[5],
                "subclass": b[6],
                "protocol": b[7],
                "endpoints": [],
                "capabilities": [],
            }
            row.update(interface=num, alternate=alt, endpoint_count=eps,
                      class_code=b[5], subclass=b[6], protocol=b[7])
        elif typ == 5 and n >= 7 and current is not None:
            ep, attr, mps, interval = b[2], b[3], b[4] | (b[5] << 8), b[6]
            transfer = {0: "control", 1: "isochronous", 2: "bulk", 3: "interrupt"}.get(attr & 3, "unknown")
            ep_row = {"endpoint": ep, "attributes": attr, "transfer": transfer,
                      "max_packet": mps, "interval": interval}
            interfaces[current]["endpoints"].append(ep_row)
            row.update(interface=current, endpoint=ep, transfer=transfer, max_packet=mps, interval=interval)
        elif typ == 0x0B and n >= 8:
            row.update(first_interface=b[2], interface_count=b[3], function_class=b[4],
                       function_subclass=b[5], function_protocol=b[6])
            iads.append(row)
        elif typ == 0x24 and n >= 3 and current is not None:
            subtype = b[2]
            if subtype == 6 and n >= 5:
                interfaces[current]["union"] = list(b[3:])
                row.update(interface=current, subtype=subtype, union=list(b[3:]))
            else:
                row.update(interface=current, subtype=subtype)
        elif typ == 0x44 and n >= 3 and current is not None:
            interfaces[current]["capabilities"].append(list(b[2:]))
            row.update(interface=current, subtype=b[2], payload=list(b[3:]))
        rows.append(row)
        i += n
    if i != len(raw):
        raise OMFTransportError("trailing partial descriptor")
    candidates = []
    for info in interfaces.values():
        number = info["interface"]
        if info["alternate"] != 0:
            continue
        capabilities = {}
        for cap in info["capabilities"]:
            if len(cap) >= 2 and cap[0] in (0x11, 0x12):
                capabilities[str(cap[0] - 0x11)] = cap[2:]
        if not capabilities:
            continue
        data_iface = None
        pairing = None
        union = info.get("union", [])
        if len(union) == 2 and union[0] == number:
            data_iface = union[1]
            pairing = "CDC Union"
        elif not union:
            matches = [g for g in iads if g["first_interface"] == number and g["interface_count"] == 2]
            if len(matches) == 1:
                data_iface, pairing = number + 1, "IAD"
        ints = [e["endpoint"] for e in info["endpoints"] if e["transfer"] == "interrupt" and e["endpoint"] & 0x80]
        data = interfaces.get(f"{data_iface}:0", {})
        data_eps = data.get("endpoints", []) if data.get("class") == 0x0A else []
        bulk_in_eps = [e for e in data_eps if e["transfer"] == "bulk" and e["endpoint"] & 0x80]
        bulk_out_eps = [e for e in data_eps if e["transfer"] == "bulk" and not e["endpoint"] & 0x80]
        bulk_in = bulk_in_eps[0]["endpoint"] if len(bulk_in_eps) == 1 else None
        bulk_out = bulk_out_eps[0]["endpoint"] if len(bulk_out_eps) == 1 else None
        bulk_out_mps = bulk_out_eps[0]["max_packet"] if len(bulk_out_eps) == 1 else None
        candidates.append({"control_interface": number, "data_interface": data_iface,
                           "pairing": pairing, "capabilities": capabilities,
                           "interrupt_in": ints[0] if len(ints) == 1 else None,
                           "bulk_in": bulk_in, "bulk_out": bulk_out,
                           "bulk_out_mps": bulk_out_mps})
    return {"configuration_value": raw[5], "descriptors": rows,
            "interfaces": interfaces, "candidates": candidates}


def read_config(dev, log, index: int, timeout: int) -> bytes:
    head = control(dev, log, 0x80, GET_DESCRIPTOR, 0x0200 | index, 0, 9, "config-header", timeout)
    if len(head) < 9 or head[1] != 2:
        raise RuntimeError("GET_DESCRIPTOR(CONFIG) returned an invalid header")
    total = head[2] | (head[3] << 8)
    if total < 9 or total > 4096:
        raise RuntimeError(f"invalid configuration length {total}")
    return control(dev, log, 0x80, GET_DESCRIPTOR, 0x0200 | index, 0, total, "config-descriptor", timeout)


def setup_bytes(bm: int, req: int, value: int, index: int, length: int) -> bytes:
    return struct.pack("<BBHHH", bm, req, value, index, length)


def control(dev, log: Any, bm: int, req: int, value: int, index: int, data_or_len, label: str, timeout: int = 1500):
    length = data_or_len if isinstance(data_or_len, int) else len(data_or_len)
    setup = setup_bytes(bm, req, value, index, length)
    log.add("control_request", label=label, setup=setup.hex(), data=(bytes(data_or_len).hex() if not isinstance(data_or_len, int) else None))
    start = time.monotonic()
    try:
        result = dev.ctrl_transfer(bm, req, value, index, data_or_len, timeout=timeout)
        if bm & 0x80:
            raw = bytes(result)
            log.add("control_response", label=label, status="ok", response=raw.hex(), length=len(raw), elapsed_ms=round((time.monotonic()-start)*1000, 3))
            return raw
        count = int(result)
        log.add("control_response", label=label, status="ok", written=count, elapsed_ms=round((time.monotonic()-start)*1000, 3))
        if count != length:
            raise OMFTransportError(f"short OUT control transfer: {count}/{length}")
        return count
    except Exception as e:
        log.add("control_response", label=label, status="error", error=repr(e), errno=getattr(e, "errno", None), libusb_code=getattr(e, "backend_error_code", None))
        raise


class Notifications:
    def __init__(self):
        self.buf = bytearray()

    def feed(self, raw: bytes) -> list[bytes]:
        self.buf.extend(raw)
        out = []
        while len(self.buf) >= 8:
            if self.buf[0] not in (0xA1, 0xC1):
                del self.buf[0]
                continue
            size = 8 + int.from_bytes(self.buf[6:8], "little")
            if size > 4096:
                del self.buf[0]
                continue
            if len(self.buf) < size:
                break
            out.append(bytes(self.buf[:size]))
            del self.buf[:size]
        return out


def read_endpoint(dev, log, endpoint, size, timeout, label):
    try:
        raw = bytes(dev.read(endpoint, size, timeout=timeout))
    except Exception as e:
        if is_timeout(e):
            return None
        log.add("read_error", label=label, endpoint=endpoint, error=repr(e),
                errno=getattr(e, "errno", None), libusb_code=getattr(e, "backend_error_code", None))
        raise
    log.append(f"ep-{endpoint:02x}-in.bin", raw)
    if getattr(log, "save_log", True) or getattr(log, "verbose", False):
        log.add("endpoint_read", label=label, endpoint=endpoint, raw_hex=raw.hex())
    return raw


def wait_ack(dev, endpoint: int, interface: int, timeout_ms: int, log: Any, label: str) -> bool:
    deadline = time.monotonic() + timeout_ms / 1000
    decoder = Notifications()
    while time.monotonic() < deadline:
        left = max(1, int((deadline - time.monotonic()) * 1000))
        raw = read_endpoint(dev, log, endpoint, 512, min(left, 250), label)
        if not raw:
            continue
        for packet in decoder.feed(raw):
            if packet[:2] != b"\xc1\x31" or len(packet) != 8:
                continue
            result, iface = struct.unpack_from("<HH", packet, 2)
            log.add("request_ack", label=label, interface=iface, raw_result=result, raw_hex=packet.hex())
            if iface == interface:
                log.add("gate", stage=label, success=result != 0)
                return result != 0
    log.add("ack_timeout", label=label, interface=interface, partial_hex=decoder.buf.hex())
    return False


def drain_notifications(dev, endpoint, log):
    for _ in range(16):
        if not read_endpoint(dev, log, endpoint, 512, 20, "stale-notification"):
            return
    raise OMFTransportError("notification endpoint did not become idle")


class WireDecoder:
    def __init__(self, max_body: int = 65535, include_hex: bool = True):
        self.buf = bytearray()
        self.active = False
        self.escaped = False
        self.max_body = max_body
        self.include_hex = include_hex
        self.frames: list[dict[str, Any]] = []
        self.errors: list[str] = []

    def _unescape_frame(self, raw: bytes) -> bytes | None:
        if b"\xfd" not in raw:
            return raw
        parts = raw.split(b"\xfd")
        out = [parts[0]]
        last = len(parts) - 1
        for idx in range(1, len(parts)):
            part = parts[idx]
            if not part:
                bad = 0xFE if idx == last else 0xFD
                self.errors.append(f"invalid escape FD {bad:02X}")
                return None
            code = part[0]
            if code not in (0xED, 0xEE, 0xEF):
                self.errors.append(f"invalid escape FD {code:02X}")
                return None
            out.append(bytes((code + 16,)))
            if len(part) > 1:
                out.append(part[1:])
        return b"".join(out)

    def _emit_frame(self, unescaped: bytes) -> None:
        if len(unescaped) > self.max_body + 5:
            self.errors.append("wire buffer limit exceeded")
            return
        if len(unescaped) < 5:
            self.errors.append("short wire header")
            return
        body_len = int.from_bytes(unescaped[3:5], "little")
        body = unescaped[5:]
        swapped = False
        if body_len != len(body) and int.from_bytes(unescaped[3:5], "big") == len(body):
            body_len = len(body)
            swapped = True
        if body_len == len(body) and body_len <= self.max_body:
            frame: dict[str, Any] = {
                "da": unescaped[0],
                "sa": unescaped[1],
                "pd": unescaped[2],
                "body_length": body_len,
                "length_endian": "big" if swapped else "little",
            }
            if self.include_hex:
                frame["body_hex"] = body.hex()
                frame["tlpc_hex"] = (unescaped[:3] + b"\0" + struct.pack("<I", body_len) + body).hex()
            else:
                frame["body"] = body
            self.frames.append(frame)
        else:
            self.errors.append(f"body length mismatch/limit: declared {body_len}, received {len(body)}")

    def _feed_slow(self, chunk: bytes) -> None:
        for v in chunk:
            if not self.active:
                if v == 0xFF:
                    self.active = True
                continue
            if self.escaped:
                if v not in (0xED, 0xEE, 0xEF):
                    self.errors.append(f"invalid escape FD {v:02X}")
                    self.buf.clear()
                    self.active = v == 0xFF
                    self.escaped = False
                    continue
                self.buf.append((v + 16) & 0xFF)
                self.escaped = False
                if len(self.buf) > self.max_body + 5:
                    self.errors.append("wire buffer limit exceeded")
                    self.buf.clear()
                    self.active = False
                continue
            if v == 0xFD:
                self.escaped = True
                continue
            if v == 0xFF:
                self.errors.append("unexpected FF; resynchronized")
                self.buf.clear()
                self.active = True
                continue
            if v == 0xFE:
                self._emit_frame(bytes(self.buf))
                self.buf.clear()
                self.escaped = False
                self.active = False
                continue
            self.buf.append(v)
            if len(self.buf) > self.max_body + 5:
                self.errors.append("wire buffer limit exceeded")
                self.buf.clear()
                self.active = False

    def feed(self, chunk: bytes) -> list[dict[str, Any]]:
        if self.escaped:
            # Handle legacy mid-escape state cleanly by feeding until frame boundary or chunk end
            self._feed_slow(chunk)
            out, self.frames = self.frames, []
            return out
        pos = 0
        n = len(chunk)
        while pos < n:
            if not self.active:
                ff = chunk.find(0xFF, pos)
                if ff == -1:
                    break
                self.active = True
                self.escaped = False
                self.buf.clear()
                pos = ff + 1
                continue
            fe = chunk.find(0xFE, pos)
            ff = chunk.find(0xFF, pos)
            if ff != -1 and (fe == -1 or ff < fe):
                seg = chunk[pos : ff + 1]
                if self.buf or b"\xfd" in seg:
                    saved = bytes(self.buf)
                    self.buf.clear()
                    self._feed_slow(saved + seg)
                else:
                    self.errors.append("unexpected FF; resynchronized")
                    self.buf.clear()
                    self.active = True
                pos = ff + 1
                continue
            if fe != -1:
                raw_frame = (bytes(self.buf) + chunk[pos:fe]) if self.buf else chunk[pos:fe]
                self.buf.clear()
                self.active = False
                self.escaped = False
                pos = fe + 1
                unescaped = self._unescape_frame(raw_frame)
                if unescaped is not None:
                    self._emit_frame(unescaped)
                continue
            self.buf.extend(chunk[pos:])
            if len(self.buf) > 2 * (self.max_body + 5):
                self.errors.append("wire buffer limit exceeded")
                self.buf.clear()
                self.active = False
            break
        out, self.frames = self.frames, []
        return out


def _frame_body(frame: dict[str, Any]) -> bytes:
    return frame["body"] if "body" in frame else bytes.fromhex(frame["body_hex"])


def framed_omf_command(body: bytes) -> bytes:
    if len(body) > 65535:
        raise OMFTransportError("OMF body exceeds 16-bit length")
    raw = bytes((0xE0, 0xE1, 0x40)) + struct.pack("<H", len(body)) + body
    escaped = (
        raw.replace(b"\xfd", b"\xfd\xed")
           .replace(b"\xfe", b"\xfd\xee")
           .replace(b"\xff", b"\xfd\xef")
    )
    return b"\xff" + escaped + b"\xfe"


def write_bulk(dev, candidate, raw, timeout, log, purpose):
    should_log = getattr(log, "save_log", True) or getattr(log, "verbose", False)
    if should_log:
        log.add("bulk_write", endpoint=candidate["bulk_out"], wire_hex=raw.hex(), purpose=purpose)
    count = dev.write(candidate["bulk_out"], raw, timeout=timeout)
    if should_log:
        log.add("bulk_write_complete", written=count, purpose=purpose)
    if count != len(raw):
        raise OMFTransportError(f"short {purpose} write {count}/{len(raw)}")


class CPReceiver:
    def __init__(self, dev, candidate, args, log, result):
        self.dev, self.candidate, self.args, self.log, self.result = dev, candidate, args, log, result
        self.in_volume = False
        self.size = None
        self.data = bytearray()
        self.fragments = 0
        self.done = False
        self.volumes = []
        self.cor = 2

    def handle(self, frame):
        if (frame["da"], frame["sa"], frame["pd"]) != (0xE1, 0xE0, 0x40):
            return
        body = _frame_body(frame)
        if len(body) < 4 or body[1] != 0x10:
            return
        cor, _, group, cmd = body[:4]
        if group not in (0x7E, 0xFE):
            return
        if cor != self.cor:
            raise OMFTransportError(f"CP response correlation {cor} != {self.cor}")
        payload = body[4:]
        if group == 0xFE:
            if len(payload) == 2 and int.from_bytes(payload, "little") != 0:
                raise OMFTransportError(f"device rejected CP export: FE/{cmd:02x} {payload.hex()}")
            return
        if cmd == 9:
            if self.in_volume or len(payload) not in (0, 4):
                raise OMFTransportError("unexpected/duplicate CP length notification")
            if len(payload) == 4:
                self.size = int.from_bytes(payload, "little")
                if not 44 <= self.size <= 0x100400:
                    raise OMFTransportError(f"invalid CP length {self.size}")
            else:
                self.size = None
            self.in_volume = True
            self.data.clear()
            self.fragments = 0
            self.log.add("export_length", valid=True, length=self.size)
            write_bulk(self.dev, self.candidate, framed_omf_command(bytes([cor, 0x10, 0xFE, 9, 0, 0])),
                       self.args.timeout, self.log, "FE/09 accept CP length")
        elif cmd == 0x0B:
            max_size = 0x100400 if self.size is None else self.size
            if not self.in_volume or not 1 <= len(payload) <= 2044 or len(self.data) + len(payload) > max_size:
                raise OMFTransportError("CP fragment before length, empty/oversized, or exceeds declared length")
            self.data.extend(payload)
            self.fragments += 1
            if self.fragments % 64 == 0:
                self.log.add("cp_progress", volume=len(self.volumes) + 1, received=len(self.data), expected=self.size)
        elif cmd == 0x0A:
            if payload or not self.in_volume:
                raise OMFTransportError(f"CP end length mismatch: {len(self.data)}/{self.size}")
            if self.size is not None and len(self.data) != self.size:
                raise OMFTransportError(f"CP end length mismatch: {len(self.data)}/{self.size}")
            if self.size is None and not 44 <= len(self.data) <= 0x100400:
                raise OMFTransportError(f"invalid CP length {len(self.data)}")
            if self.data[:2] != b"CP":
                raise OMFTransportError("completed export object lacks CP signature")
            actual_size = len(self.data)
            number = len(self.volumes) + 1
            name = f"cp-{number:04d}.bin"
            self.log.save(name, bytes(self.data))
            self.volumes.append({"file": name, "size": actual_size, "fragments": self.fragments,
                                 "sha256": hashlib.sha256(self.data).hexdigest()})
            self.result["cp_volumes"] = self.volumes
            self.in_volume = False
            self.size = None
            self.data.clear()
            if self.args.receive_cp == number:
                self.done = True
                self.result["cp_capture_complete"] = True
                self.result["whole_export_complete"] = False
                return
            if number >= 4096 or sum(v["size"] for v in self.volumes) > 512 * 1024 * 1024:
                raise OMFTransportError("export volume/byte limit reached")
            write_bulk(self.dev, self.candidate, framed_omf_command(bytes([cor, 0x10, 0xFE, 0x0A, 0, 0])),
                       self.args.timeout, self.log, "FE/0A request next CP volume")
        elif cmd == 2:
            if payload or self.in_volume:
                raise OMFTransportError("whole-export marker arrived with incomplete CP object")
            self.done = True
            self.result["whole_export_complete"] = True
            self.result["cp_capture_complete"] = True
            self.log.add("whole_export_complete", volumes=len(self.volumes))


def receive_cp(dev, candidate, args, log, result, decoder):
    receiver = CPReceiver(dev, candidate, args, log, result)
    result.setdefault("bulk_bytes", 0)
    result.setdefault("frame_count", 0)
    result["whole_export_complete"] = False
    should_log = getattr(log, "save_log", True) or getattr(log, "verbose", False)
    prev_include_hex = getattr(decoder, "include_hex", True)
    decoder.include_hex = should_log
    incoming: queue.Queue[bytes | BaseException] = queue.Queue(maxsize=64)
    stop = threading.Event()

    def reader_loop():
        try:
            while not stop.is_set():
                raw = read_endpoint(dev, log, candidate["bulk_in"], 65536, 100, "cp-capture")
                if not raw:
                    continue
                while not stop.is_set():
                    try:
                        incoming.put(raw, timeout=0.1)
                        break
                    except queue.Full:
                        continue
        except BaseException as err:
            while not stop.is_set():
                try:
                    incoming.put(err, timeout=0.1)
                    break
                except queue.Full:
                    continue

    reader = threading.Thread(target=reader_loop, name="nec-cp-usb-reader", daemon=True)
    reader.start()
    deadline = time.monotonic() + args.export_timeout
    try:
        while time.monotonic() < deadline:
            try:
                item = incoming.get(timeout=min(0.25, max(0.001, deadline - time.monotonic())))
            except queue.Empty:
                continue
            if isinstance(item, BaseException):
                raise item
            result["bulk_bytes"] += len(item)
            for frame in decoder.feed(item):
                observe_frame(frame, log, result)
                receiver.handle(frame)
            if decoder.errors:
                raise OMFTransportError("malformed wire during CP transfer: " + "; ".join(decoder.errors))
            if receiver.done:
                return
        raise OMFTransportError("CP capture deadline reached")
    finally:
        stop.set()
        while True:
            try:
                incoming.get_nowait()
            except queue.Empty:
                break
        reader.join(timeout=2)
        decoder.include_hex = prev_include_hex
        if receiver.data:
            log.save(f"cp-{len(receiver.volumes)+1:04d}.partial", bytes(receiver.data))


def observe_frame(frame, log, result):
    result["frame_count"] += 1
    should_log = getattr(log, "save_log", True) or getattr(log, "verbose", False)
    if should_log:
        body = _frame_body(frame)
        if len(body) >= 4 and (frame["da"], frame["sa"], frame["pd"]) == (0xE1, 0xE0, 0x40):
            log.add("omf_message", correlation=body[0], route=body[1],
                    group=body[2], command=body[3], payload_hex=body[4:].hex())
        if "body_hex" in frame:
            log.add("wire_frame", **frame)
        else:
            wire = {
                "da": frame["da"],
                "sa": frame["sa"],
                "pd": frame["pd"],
                "body_length": frame["body_length"],
                "body_hex": body.hex(),
                "length_endian": frame["length_endian"],
                "tlpc_hex": (bytes((frame["da"], frame["sa"], frame["pd"], 0))
                             + struct.pack("<I", frame["body_length"]) + body).hex(),
            }
            log.add("wire_frame", **wire)
    elif getattr(log, "progress", None) is not None and (frame["da"], frame["sa"], frame["pd"]) == (0xE1, 0xE0, 0x40):
        body = _frame_body(frame)
        if len(body) >= 4 and body[2] == 126 and body[3] == 11:
            log.progress.advance(len(body) - 4)
