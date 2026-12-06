import time
from contextlib import nullcontext
from common.progress import bar

from crypto.misty1 import FormatError
from protocol.omf.link import OMFLink
from protocol.omf.nec_mode import DiagnosticMode


PROTECTED_C_PAGES = (0x000, 0x035, 0x036, 0x037, 0x038,
                     0x089, 0x08A, 0x08B, 0x08C, 0x08F)
HASH_MAIN_PAGES = (0x05C0, 0x05C1)
HASH_BACKUP_PAGES = (0x08E2, 0x08E3)
PROTECTED_A_PAGES = (0x0001, 0x0002)


class Commit(DiagnosticMode):
    def __init__(self, link, log, result, transact, nv_body, delay, *, vintage=False, m1=False, m2=False):
        self.link, self.log, self.result = link, log, result
        self.transact, self.nv_body, self.delay = transact, nv_body, delay
        self.vintage = bool(vintage)
        self.m1 = bool(m1)
        self.m2 = bool(m2)
        if sum((self.vintage, self.m1, self.m2)) > 1:
            raise ValueError("--m1, --m2 and --vintage are mutually exclusive")
        self.correlation = 0x10
        self.progress = None
        self.owns_mode = False
        self.synchronized = True
        self.result["commit"] = {"phase": "preflight", "complete": False}
        self.state = self.result["commit"]

    def checkpoint(self, phase):
        self.state["phase"] = phase
        self.log.result("result.log", self.result)
        if self.progress is not None:
            self.progress.set_postfix_str(phase, refresh=True)

    def request(self, group, command, payload=b"", size=0, destination=0xE0,
                name=None, timeout=20):
        mid = self.correlation
        self.correlation = self.correlation % 255 + 1
        body = bytes((mid, 0x10, group, command)) + payload
        time.sleep(self.delay)
        self.synchronized = False
        value = self.transact(self.link, self.log, body, destination, size,
                              name or f"commit-{mid:02x}-{group:02x}-{command:02x}",
                              timeout=timeout)
        self.synchronized = True
        return value

    def raw_read(self, bank, offset, length, name):
        mid = self.correlation
        self.correlation = self.correlation % 255 + 1
        body = self.nv_body(bank, "read", offset, length, correlation=mid,
                            vintage=self.vintage, m1=self.m1, m2=self.m2)
        time.sleep(self.delay)
        self.synchronized = False
        data = self.transact(self.link, self.log, body,
                             0xE4 if bank == "ccpu" else 0xE0, length, name)
        self.synchronized = True
        return data

    def page(self, page, label):
        data = self.request(0x41, 2, page.to_bytes(2, "little"), 16, name=label)
        if self.progress is not None:
            self.progress.update(1)
        return data

    def snapshot(self, label):
        pages, copies = {}, {}
        for index, page in enumerate(PROTECTED_C_PAGES):
            pages[page] = self.page(0x1000 + page, f"{label}-ccpu-page-{page:04x}")
            copies[page] = self.page(0x0800 + index, f"{label}-backup-page-{page:04x}")
        main_hash = b"".join(self.page(p, f"{label}-hash-{p:04x}") for p in HASH_MAIN_PAGES)
        backup_hash = b"".join(self.page(p, f"{label}-hash-backup-{p:04x}") for p in HASH_BACKUP_PAGES)
        if pages != copies:
            raise FormatError("NEC protected CCPU main/backup pages differ")
        if main_hash != backup_hash:
            raise FormatError("NEC primary and backup hash slots differ")
        if main_hash in (bytes(32), b"\xff" * 32):
            raise FormatError("NEC protected hash slot is blank; unsupported/uninitialized layout")
        acpu = {}
        for index, page in enumerate(PROTECTED_A_PAGES):
            value = self.page(page, f"{label}-acpu-page-{page:04x}")
            backup = self.page(0x08E0 + index, f"{label}-acpu-backup-{page:04x}")
            if value != backup:
                raise FormatError("NEC protected ACPU main/backup pages differ")
            acpu[f"{page:04x}"] = value.hex()
        self.state[label] = {"pages": {f"{p:04x}": data.hex() for p, data in pages.items()},
                             "acpu_pages": acpu,
                             "main_hash_hex": main_hash.hex(),
                             "backup_hash_hex": backup_hash.hex()}
        self.checkpoint(label)
        return pages, main_hash

    @staticmethod
    def expected_pages(pages, offset, data):
        expected = {}
        protected_changed = False
        for page, original in pages.items():
            value = bytearray(original)
            start = max(offset, page * 16)
            end = min(offset + len(data), page * 16 + 16)
            for address in range(start, end):
                value[address - page * 16] = data[address - offset]
            expected[page] = bytes(value)
            relevant = (0,) if page == 0 else range(16)
            protected_changed |= any(original[i] != value[i] for i in relevant)
        return expected, protected_changed

    def verify_target_mapping(self, pages, offset, original):
        for address, value in enumerate(original, offset):
            page, within = divmod(address, 16)
            if page in pages and pages[page][within] != value:
                raise FormatError("raw CCPU bytes disagree with protected page layout")

    def write_vintage_ccpu(self, offset, data, before):
        if not before or len(before) != len(data):
            raise ValueError("CCPU before-image must match the nonempty write length")
        self.state.update({
            "bank": "ccpu",
            "vintage": True,
            "passthrough": True,
            "hash_commit_used": False,
            "persistence_verified": False,
            "power_cycle_persistence_verified": False,
        })
        self.checkpoint("recheck-original-before-write")
        if self.raw_read("ccpu", offset, len(before), "pre-write-original") != before:
            raise FormatError("CCPU original changed before write")
        if data == before:
            self.state["write_skipped_unchanged"] = True
            self.checkpoint("final-readback")
            actual = self.raw_read("ccpu", offset, len(data), "final-readback")
            self.result["readback_hex"] = actual.hex()
            self.result["readback_verified"] = actual == data
            if actual != data:
                raise FormatError("CCPU final readback differs")
        else:
            self.checkpoint("write-nv")
            self.result["device_write_attempted"] = True
            self.log.result("result.log", self.result)
            payload = b"\0" + offset.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
            self.request(0, 1, payload, destination=0xE4, name="write-ccpu")
            self.result["device_write_acknowledged"] = True
            self.checkpoint("immediate-readback")
            actual = self.raw_read("ccpu", offset, len(data), "readback")
            self.result["readback_hex"] = actual.hex()
            self.result["readback_verified"] = actual == data
            if actual != data:
                raise FormatError("CCPU write acknowledged but immediate readback differs")
        self.state["target_readback_verified"] = True
        self.state["complete"] = True
        self.result["commit_verified"] = False
        self.checkpoint("complete")

    def write(self, bank, offset, data, before):
        if self.vintage and bank not in ("acpu", "ccpu"):
            raise FormatError(
                f"vintage NEC NV write only supports --bank acpu or ccpu (got {bank}); "
                "NoClear is unsupported"
            )
        total = 2 * (2 * len(PROTECTED_C_PAGES) + len(HASH_MAIN_PAGES)
                     + len(HASH_BACKUP_PAGES) + 2 * len(PROTECTED_A_PAGES))
        context = (nullcontext() if self.vintage or bank not in ("acpu", "ccpu")
                   else bar(desc="M1 NV" if self.m1 else "M2 NV" if self.m2 else "Hashing",
                            total=None if self.m1 or self.m2 else total, unit="page"))
        with context as progress:
            self.progress = progress
            try:
                if self.m1:
                    from protocol.omf.nec_nor_nv import write_m1
                    return write_m1(self, bank, offset, data, before)
                if self.m2:
                    from protocol.omf.nec_nor_nv import write_m2
                    return write_m2(self, bank, offset, data, before)
                if self.vintage:
                    if bank == "ccpu":
                        return self.write_vintage_ccpu(offset, data, before)
                    from protocol.omf.nec_acpu_nv import write_vintage_acpu
                    return write_vintage_acpu(self, offset, data, before)
                if bank == "acpu":
                    from protocol.omf.nec_acpu_nv import write_acpu
                    return write_acpu(self, offset, data, before)
                if bank == "ccpu":
                    self.enter()
                    self.checkpoint("pre-write-hash-check")
                    self.request(0x7B, 1, name="before-hash-check")
                    pages, original_hash = self.snapshot("before-protected")
                    self.verify_target_mapping(pages, offset, before)
                    expected_pages, hash_must_change = self.expected_pages(pages, offset, data)
                self.checkpoint("recheck-original-before-write")
                if self.raw_read(bank, offset, len(before), "pre-write-original") != before:
                    raise FormatError("NV original changed before write")
                self.checkpoint("write-nv")
                self.result["device_write_attempted"] = True
                self.log.result("result.log", self.result)
                mid = self.correlation
                self.correlation = mid % 255 + 1
                body = self.nv_body(bank, "write", offset, len(data), data, correlation=mid)
                self.synchronized = False
                time.sleep(self.delay)
                self.transact(self.link, self.log, body,
                              0xE4 if bank == "ccpu" else 0xE0, 0, "write")
                self.synchronized = True
                self.result["device_write_acknowledged"] = True
                self.checkpoint("immediate-readback")
                actual = self.raw_read(bank, offset, len(data), "readback")
                self.result["readback_hex"] = actual.hex()
                if actual != data:
                    raise FormatError("NV write acknowledged but immediate readback differs")
                self.result["readback_verified"] = True
                if bank == "ccpu":
                    self.checkpoint("recalculate-hash-and-backup")
                    self.state["hash_write_attempted"] = True
                    self.request(0x7B, 0, name="write-device-hash")
                    self.state["hash_write_acknowledged"] = True
                self.checkpoint("force-write")
                self.state["force_write_attempted"] = True
                self.request(0x4F, 0x24, name="force-nvm-write")
                self.state["force_write_acknowledged"] = True
                if bank == "ccpu":
                    self.checkpoint("verify-protected-pages-and-hash")
                    after_pages, after_hash = self.snapshot("after-protected")
                    if after_pages != expected_pages:
                        raise FormatError("protected NV readback changed unexpected bytes or missed target")
                    if self.state["after-protected"]["acpu_pages"] != self.state["before-protected"]["acpu_pages"]:
                        raise FormatError("protected ACPU pages changed during CCPU commit")
                    self.state["protected_pages_verified"] = True
                    self.state["hash_changed"] = after_hash != original_hash
                    if hash_must_change and not self.state["hash_changed"]:
                        raise FormatError("protected bytes changed but device hash did not change")
                    self.request(0x7B, 1, name="after-hash-check")
                    self.state["device_hash_check_verified"] = True
                    self.state["primary_backup_verified"] = True
                self.checkpoint("post-commit-readback")
                actual = self.raw_read(bank, offset, len(data), "committed-readback")
                self.result["readback_hex"] = actual.hex()
                if actual != data:
                    raise FormatError("NV changed after commit; final readback differs")
                self.state["target_readback_verified"] = True
                self.leave()
                self.state["complete"] = True
                self.result["commit_verified"] = True
                self.checkpoint("complete")
            except BaseException as error:
                self.state["error"] = f"{type(error).__name__}: {error}"
                if self.owns_mode and not self.state.get("mode_exit_verified"):
                    self.state["mode_exit_deferred"] = "commit incomplete"
                self.log.result("result.log", self.result)
                raise
            finally:
                self.progress = None
