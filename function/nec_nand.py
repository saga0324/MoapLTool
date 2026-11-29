#!/usr/bin/env python3
from __future__ import annotations
from common.io import read_metadata, write_metadata, read_record, write_record, print_hex, logging_enabled, print_status

import argparse
from common.cli import error_text, print_cli_error, run_cli
import hashlib
import os
from pathlib import Path
import sys
import time

from common.textlog import write_report

from protocol.omf.nand import (
    PAGE, OOB, PAGES_PER_BLOCK, SIZES, VINTAGE_BLOCKS, VINTAGE_PAGE,
    VINTAGE_PAGES_PER_BLOCK, DumpError, Log, Link,
)
from protocol.omf.nec_mode import add_nec_vintage_argument

def atomic_metadata(path, value):
    write_metadata(path, value)


class Store:
    def __init__(self, root, plan, resume):
        self.root, self.plan, self.count = root, plan, 0
        self.vintage = bool(plan.get("vintage", False))
        self.page_size = VINTAGE_PAGE if self.vintage else SIZES[plan["area"]]
        self.manifest = {"version": 1, "plan": plan, "committed_pages": 0,
                         "completed": False, "device": None, "sessions": []}
        self.files = {}
        self.index = None
        if resume:
            self.manifest = read_metadata(root / "manifest.json")
            if self.manifest["version"] != 1 or self.manifest["plan"] != plan:
                raise DumpError("resume range/command/area differs from manifest")
            self.count = self.manifest["committed_pages"]
            if not 0 <= self.count <= plan["pages"]:
                raise DumpError("invalid committed page count")
        else:
            root.mkdir(parents=True, exist_ok=False)
        try:
            if self.vintage:
                self.files["nand.bin"] = ((root / "nand.bin").open("r+b" if resume else "x+b", buffering=1048576), VINTAGE_PAGE)
            else:
                for name, size in (("onenand.bin", 4096), ("onenand.oob", 128)):
                    if (name.endswith(".bin") and plan["area"] == "oob") or (name.endswith(".oob") and plan["area"] == "main"):
                        continue
                    self.files[name] = ((root / name).open("r+b" if resume else "x+b", buffering=1048576), size)
            journal = root / "pages.index"
            self.index = journal.open("r+b" if resume else "x+b", buffering=1048576)
            if resume:
                self.validate_prefix()
            else:
                self.checkpoint()
        except BaseException:
            self.close()
            raise

    def validate_prefix(self):
        for f, size in self.files.values():
            if os.fstat(f.fileno()).st_size < self.count * size:
                raise DumpError("dump shorter than committed prefix")
        for i in range(self.count):
            try:
                row = read_record(self.index)
            except (ValueError, UnicodeError) as error:
                raise DumpError("invalid committed page journal") from error
            if row["page"] != self.plan["start_page"] + i:
                raise DumpError("journal address mismatch")
            data = b"".join(f.read(size) for f, size in self.files.values())
            if hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise DumpError(f"resume checksum mismatch at page {row['page']}")
        cut = self.index.tell()
        for f, size in self.files.values():
            f.truncate(self.count * size)
            f.seek(self.count * size)
        self.index.truncate(cut)
        self.index.seek(cut)

    def bind(self, identity):
        old = self.manifest["device"]
        if old is not None and (not identity["serial_sha256"] or identity != old):
            raise DumpError("resume device identity differs or serial is unavailable")
        self.manifest["device"] = identity

    def append(self, data, row):
        if row["page"] != self.plan["start_page"] + self.count or len(data) != self.page_size:
            raise DumpError("invalid page/address passed to output")
        if "nand.bin" in self.files:
            f, _ = self.files["nand.bin"]
            if f.write(data) != VINTAGE_PAGE:
                raise DumpError("short local NAND write")
        if "onenand.bin" in self.files:
            f, _ = self.files["onenand.bin"]
            if f.write(data[:4096]) != 4096:
                raise DumpError("short local main-file write")
        if "onenand.oob" in self.files:
            f, _ = self.files["onenand.oob"]
            spare = data[4096:] if self.plan["area"] == "both" else data
            if f.write(spare) != 128:
                raise DumpError("short local OOB-file write")
        write_record(self.index, row)
        self.count += 1

    def checkpoint(self):
        self.flush()
        self.manifest["committed_pages"] = self.count
        atomic_metadata(self.root / "manifest.json", {k: v for k, v in self.manifest.items() if k != "sessions"})

    def flush(self):
        for f, size in self.files.values():
            f.flush()
            os.fsync(f.fileno())
        self.index.flush()
        os.fsync(self.index.fileno())

    def close(self):
        for f, size in self.files.values():
            f.close()
        if self.index:
            self.index.close()


class ConsoleStore:
    def __init__(self, plan):
        self.plan, self.count = plan, 0
        self.vintage = bool(plan.get("vintage", False))
        self.page_size = VINTAGE_PAGE if self.vintage else SIZES[plan["area"]]
        self.manifest = {'sessions': [], 'completed': False}

    def bind(self, identity):
        self.manifest['device'] = identity

    def append(self, data, row):
        absolute = self.plan['start_page'] + self.count
        if row['page'] != absolute or len(data) != self.page_size:
            raise DumpError('invalid console NAND page/address')
        if self.vintage:
            print_hex(data, absolute * VINTAGE_PAGE, label=f'PAGE {absolute:08X} RAW')
        else:
            if self.plan['area'] in ('main', 'both'):
                print_hex(data[:PAGE], absolute * PAGE, label=f'PAGE {absolute:08X} MAIN')
            if self.plan['area'] in ('oob', 'both'):
                spare = data[PAGE:] if self.plan['area'] == 'both' else data
                print_hex(spare, absolute * OOB, label=f'PAGE {absolute:08X} OOB')
        self.count += 1

    def checkpoint(self):
        pass

    def flush(self):
        pass

    def close(self):
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read NEC runtime NAND pages.')
    parser.add_argument("--output", type=Path, help="dump directory (omit to print HEX/ASCII)")
    parser.add_argument("--vid", type=lambda x: int(x, 0), required=True)
    parser.add_argument("--pid", type=lambda x: int(x, 0), required=True)
    parser.add_argument("--interface", type=int, default=2)
    parser.add_argument("--start-block", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--start-page", type=int, default=0, help="page within the first block (0..63; 0..31 with --vintage)")
    limits = parser.add_mutually_exclusive_group()
    limits.add_argument("--pages", type=int)
    limits.add_argument("--blocks", type=int)
    parser.add_argument("--area", choices=SIZES, default="both")
    parser.add_argument("--command", choices=("13", "40"), default="13", help="13=physical; 40=block replacement mapping")
    parser.add_argument("--delay", type=float, default=0.01, help="seconds between completed page requests (default 0.01)")
    parser.add_argument("--warmup", type=float, default=1)
    parser.add_argument("--timeout", type=int, default=2500, help="USB timeout in milliseconds")
    parser.add_argument("--page-timeout", type=float, default=8)
    parser.add_argument("--checkpoint-pages", type=int, default=64)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--no-progress", action="store_true", help="disable progress bar")
    parser.add_argument("--trace", action="store_true", help="record raw wire traffic")
    add_nec_vintage_argument(parser, default=False)
    args = parser.parse_args(argv)
    from common.cli import require_usb_ids
    require_usb_ids(args, parser)
    if not 0 <= args.interface <= 255:
        parser.error("--interface must be in 0..255")
    if args.resume and args.output is None:
        parser.error('--resume requires --output')
    if args.vintage:
        if args.command != "13":
            parser.error("--vintage NEC NAND only supports --command 13 (4F/40 is absent)")
        if args.area != "both":
            parser.error("--vintage NEC NAND 4F/13 returns fixed 528-byte combined pages without an area selector; omit --area or use --area both")
    pages_per_block = VINTAGE_PAGES_PER_BLOCK if args.vintage else PAGES_PER_BLOCK
    page_bytes = VINTAGE_PAGE if args.vintage else SIZES[args.area]
    count = args.pages if args.pages is not None else (args.blocks * pages_per_block if args.blocks is not None else pages_per_block)
    start = args.start_block * pages_per_block + args.start_page
    if not (0 <= args.start_block < VINTAGE_BLOCKS and 0 <= args.start_page < pages_per_block and count > 0 and start + count <= VINTAGE_BLOCKS * pages_per_block):
        parser.error(f"invalid range (protocol limit: {VINTAGE_BLOCKS} blocks, {pages_per_block} pages/block)")
    if not (0 <= args.delay <= 30 and 0 <= args.warmup <= 30 and 1 <= args.checkpoint_pages <= 4096
            and args.timeout > 0 and 0 < args.page_timeout <= 60):
        parser.error("invalid timing/checkpoint options")
    try:
        from common.progress import bar as progress_bar
        if args.vintage:
            plan = {"start_page": start, "pages": count, "area": args.area, "command": args.command,
                    "vintage": True, "page_bytes": VINTAGE_PAGE, "pages_per_block": VINTAGE_PAGES_PER_BLOCK}
        else:
            plan = {"start_page": start, "pages": count, "area": args.area, "command": args.command}
        store = Store(args.output, plan, args.resume) if args.output else ConsoleStore(plan)
    except Exception as error:
        print_cli_error(error)
        return 1
    log, link = None, None
    initially = store.count
    session = {"started_at": time.time(), "initial_pages": initially, "delay": args.delay,
               "trace": args.trace, "interface": args.interface, "vintage": bool(args.vintage)}
    started = time.perf_counter()
    transfer_started = None
    read_seconds = 0
    latencies = []
    code = 1
    failure = None
    try:
        log_root = args.output
        if log_root is None and (logging_enabled() or args.trace):
            log_root = Path(__file__).resolve().parents[1] / 'captures' / ('nec-nand-' + str(time.time_ns()))
            log_root.mkdir(parents=True, exist_ok=False)
        log = Log(log_root, args.trace)
        if log.events is not None and log_root is not None:
            print_status(f'Log directory: {log_root.resolve()}')
        link = Link(args, log)
        if store.count < count:
            link.open()
            store.bind(link.identity)
            store.checkpoint()
            time.sleep(args.warmup)
            transfer_started = time.perf_counter()
            with progress_bar(total=count, initial=store.count, unit="page", desc="NAND", no_progress=args.no_progress) as bar:
                while store.count < count:
                    if store.count > initially and args.delay:
                        time.sleep(args.delay)
                    absolute = start + store.count
                    cor = store.count % 255 + 1
                    if args.vintage:
                        data, row = link.page(absolute, int(args.command, 16), args.area, cor, vintage=True)
                    else:
                        data, row = link.page(absolute, int(args.command, 16), args.area, cor)
                    store.append(data, row)
                    read_seconds += row["read_seconds"]
                    latencies.append(row["read_seconds"])
                    if len(latencies) > 2048:
                        del latencies[0]
                    if store.count % args.checkpoint_pages == 0:
                        store.checkpoint()
                    elapsed = time.perf_counter() - transfer_started
                    rate = (store.count - initially) * page_bytes / max(elapsed, 1e-9)
                    bar.set_postfix_str(f"{rate / 1024:.1f} KiB/s b{row['block']:04X}/p{row['page_in_block']:02X}", refresh=False)
                    bar.update(1)
        code = 0
    except KeyboardInterrupt:
        code = 130
        failure = "interrupted"
        session["error"] = "interrupted; complete pages preserved"
    except Exception as error:
        failure = error_text(error)
        session["error"] = repr(error)
    finally:
        try:
            store.flush()
        except OSError as error:
            session["output_flush_error"] = repr(error)
            failure = failure or f"output flush failed: {error}"
            code = 1
        transfer_elapsed = time.perf_counter() - transfer_started if transfer_started is not None else 0
        if link:
            link.close()
            session["usb_cleanup_errors"] = link.cleanup_errors
            if link.cleanup_errors:
                code = 1
        elapsed = time.perf_counter() - started
        n = store.count - initially
        size = n * page_bytes
        session.update(pages_read=n, bytes_read=size, transfer_seconds=transfer_elapsed,
                       session_seconds=elapsed, read_request_seconds=read_seconds,
                       effective_bytes_per_second=size / transfer_elapsed if transfer_elapsed else 0,
                       read_bytes_per_second=size / read_seconds if read_seconds else 0,
                       session_bytes_per_second=size / elapsed if elapsed else 0,
                       final_pages=store.count)
        if latencies:
            ordered = sorted(latencies)
            session["last_2048_latency_ms"] = {"median": ordered[len(ordered) // 2] * 1000,
                                               "p95": ordered[int((len(ordered) - 1) * .95)] * 1000}
        if log_root is not None:
            write_report(log_root / 'result.log', session)
        store.manifest["completed"] = code == 0 and store.count == count
        try:
            store.checkpoint()
        finally:
            store.close()
            if log:
                log.close()
        completed = store.manifest["completed"]
        if completed:
            message = f"NAND read: {store.count:,} pages"
            if args.output is not None:
                message += f" -> {args.output}"
            print_status(message)
        else:
            reason = failure or ", ".join(session.get("usb_cleanup_errors", [])) or "transfer incomplete"
            print_status(f"NAND read stopped ({store.count:,}/{count:,} pages): {reason}",
                         file=sys.stderr, ok=False)
    return code


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
