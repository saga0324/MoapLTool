import time

from crypto.misty1 import FormatError
from protocol.omf.nec_nv_commit import HASH_MAIN_PAGES, PROTECTED_A_PAGES, PROTECTED_C_PAGES

HASH_KEYS = tuple(("acpu", page) for page in HASH_MAIN_PAGES)
FLASH_SAVE_TIMEOUT = 30


def read_pages(commit, keys, label):
    pages = {}
    for bank, page in sorted(keys):
        name = f"{label}-{bank}-{page:04x}"
        commit.checkpoint(name)
        physical_page = page + (0x1000 if bank == "ccpu" else 0)
        pages[bank, page] = commit.page(physical_page, name)
    return pages


def build_expected_pages(original, bank, offset, data, before, label):
    for address, value in enumerate(before, offset):
        page, within = divmod(address, 16)
        if original[bank, page][within] != value:
            raise FormatError(f"{label} raw original differs from Flash before-image")
    expected = dict(original)
    for page in range(offset // 16, (offset + len(data) - 1) // 16 + 1):
        value = bytearray(original[bank, page])
        for address in range(max(offset, page * 16), min(offset + len(data), page * 16 + 16)):
            value[address % 16] = data[address - offset]
        expected[bank, page] = bytes(value)
    return expected


def verify_raw_readback(commit, bank, offset, data, label, error_message):
    commit.checkpoint(label)
    actual = commit.raw_read(bank, offset, len(data), label)
    commit.result["readback_hex"] = actual.hex()
    commit.result["readback_verified"] = actual == data
    if actual != data:
        raise FormatError(error_message)


def wait_flash_pages(commit, target_keys, expected, label, timeout_message, *, state_key=None):
    deadline = time.monotonic() + FLASH_SAVE_TIMEOUT
    while True:
        actual = read_pages(commit, target_keys, label)
        if state_key is not None:
            commit.state[state_key] = {f"{page:04x}": value.hex() for (_, page), value in actual.items()}
        if all(actual[key] == expected[key] for key in target_keys):
            return actual
        if time.monotonic() >= deadline:
            raise TimeoutError(timeout_message)


def hash_slot(pages):
    return b"".join(pages[key] for key in HASH_KEYS)


def hash_input(pages):
    acpu = pages["acpu", 1] + pages["acpu", 2][15:16]
    ccpu = b"".join(pages["ccpu", page][:1] if page == 0 else pages["ccpu", page]
                    for page in PROTECTED_C_PAGES)
    return acpu + ccpu


def write_noclear(commit, offset, data, before):
    commit.state.update({"bank": "noclear", "hash_commit_used": False,
                         "flash_target_readback_verified": False,
                         "persistence_verified": False, "power_cycle_persistence_verified": False})
    commit.result["commit_verified"] = False
    commit.enter()
    commit.checkpoint("recheck-original-before-write")
    if commit.raw_read("noclear", offset, len(before), "pre-write-original") != before:
        raise FormatError("NoClear original changed before write")
    if data == before:
        commit.state["write_skipped_unchanged"] = True
        verify_raw_readback(commit, "noclear", offset, data, "final-readback",
                            "NoClear final readback differs")
    else:
        commit.checkpoint("write-nv")
        commit.result["device_write_attempted"] = True
        commit.log.result("result.log", commit.result)
        payload = b"\0" + offset.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
        commit.request(0, 3, payload, name="write-noclear")
        commit.result["device_write_acknowledged"] = True
        verify_raw_readback(commit, "noclear", offset, data, "immediate-readback",
                            "NoClear write acknowledged but immediate readback differs")
    commit.state["target_readback_verified"] = True
    commit.leave()
    commit.state["complete"] = True
    commit.checkpoint("complete")


def write_m1(commit, bank, offset, data, before):
    commit.nv_body(bank, "write", offset, len(data), data, m1=True)
    if not before or len(before) != len(data):
        raise ValueError("M1 before-image must match the nonempty write length")
    if bank == "noclear":
        commit.state["m1"] = True
        return write_noclear(commit, offset, data, before)
    commit.state.update({"bank": bank, "m1": True, "hash_commit_used": False,
                         "flash_target_readback_verified": False,
                         "persistence_verified": False, "power_cycle_persistence_verified": False})
    target_keys = {(bank, page) for page in range(offset // 16, (offset + len(data) - 1) // 16 + 1)}
    commit.enter()
    original = read_pages(commit, target_keys, "before-flash")
    commit.state["before_flash"] = {f"{page:04x}": value.hex() for (_, page), value in original.items()}
    expected = build_expected_pages(original, bank, offset, data, before, "M1")
    commit.checkpoint("recheck-original-before-write")
    if commit.raw_read(bank, offset, len(before), "pre-write-original") != before:
        raise FormatError("M1 original changed before write")
    if data == before:
        commit.state["write_skipped_unchanged"] = True
        commit.state["after_flash"] = dict(commit.state["before_flash"])
    else:
        commit.checkpoint("write-nv")
        commit.result["device_write_attempted"] = True
        commit.log.result("result.log", commit.result)
        payload = b"\0" + offset.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
        commit.request(0, 1, payload,
                       destination=0xE4 if bank == "ccpu" else 0xE0, name=f"write-{bank}")
        commit.result["device_write_acknowledged"] = True
        verify_raw_readback(commit, bank, offset, data, "immediate-readback",
                            "M1 immediate-readback differs from requested bytes")
        wait_flash_pages(commit, target_keys, expected, "verify-flash-save",
                         "M1 Flash target pages did not match the requested change",
                         state_key="after_flash")
    commit.state["flash_target_readback_verified"] = True
    verify_raw_readback(commit, bank, offset, data, "committed-readback",
                        "M1 committed-readback differs from requested bytes")
    commit.state["target_readback_verified"] = True
    commit.leave()
    commit.state["complete"] = True
    commit.result["commit_verified"] = True
    commit.checkpoint("complete")


def write_m2(commit, bank, offset, data, before):
    commit.nv_body(bank, "write", offset, len(data), data, m2=True)
    if not before or len(before) != len(data):
        raise ValueError("M2 before-image must match the nonempty write length")
    if bank == "noclear":
        commit.state["m2"] = True
        return write_noclear(commit, offset, data, before)
    commit.state.update({"bank": bank, "m2": True, "hash_commit_used": True,
                         "persistence_verified": False, "power_cycle_persistence_verified": False})
    target_keys = {(bank, page) for page in range(offset // 16, (offset + len(data) - 1) // 16 + 1)}
    keys = target_keys | set(HASH_KEYS)
    keys.update(("acpu", page) for page in PROTECTED_A_PAGES)
    keys.update(("ccpu", page) for page in PROTECTED_C_PAGES)
    commit.enter()
    commit.checkpoint("pre-write-hash-check")
    commit.request(0x7B, 1, name="before-hash-check")
    original = read_pages(commit, keys, "before-flash")
    original_hash = hash_slot(original)
    if original_hash[:20] in (bytes(20), b"\xff" * 20):
        raise FormatError("M2 protected hash slot is blank")
    commit.state["before_flash"] = {f"{area}:{page:04x}": value.hex()
                                    for (area, page), value in original.items()}
    expected = build_expected_pages(original, bank, offset, data, before, "M2")
    commit.checkpoint("recheck-original-before-write")
    if commit.raw_read(bank, offset, len(before), "pre-write-original") != before:
        raise FormatError("M2 original changed before write")
    if data == before:
        commit.state["write_skipped_unchanged"] = True
        commit.state["hash_changed"] = False
        commit.state["after_flash"] = dict(commit.state["before_flash"])
    else:
        commit.checkpoint("write-nv")
        commit.result["device_write_attempted"] = True
        commit.log.result("result.log", commit.result)
        payload = b"\0" + offset.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
        commit.request(0, 1, payload, destination=0xE4 if bank == "ccpu" else 0xE0, name=f"write-{bank}")
        commit.result["device_write_acknowledged"] = True
        verify_raw_readback(commit, bank, offset, data, "immediate-readback",
                            "M2 write acknowledged but immediate readback differs")
        # CCPU save is asynchronous. Hash generation must see the new NOR pages.
        wait_flash_pages(commit, target_keys, expected, "wait-flash-save",
                         "M2 Flash target pages did not match after write; hash update not sent")
        commit.state["flash_target_readback_verified"] = True
        other_keys = keys - set(HASH_KEYS) - target_keys
        if other_keys:
            prepared = read_pages(commit, other_keys, "before-hash-update")
            if any(prepared[key] != expected[key] for key in prepared):
                raise FormatError("M2 protected/target Flash pages differ before hash update")
        commit.checkpoint("recalculate-hash")
        commit.state["hash_write_attempted"] = True
        commit.request(0x7B, 0, name="write-device-hash")
        commit.state["hash_write_acknowledged"] = True
        after = read_pages(commit, keys, "after-flash")
        if any(after[key] != expected[key] for key in keys if key not in HASH_KEYS):
            raise FormatError("M2 protected/target Flash pages differ after commit")
        after_hash = hash_slot(after)
        if after_hash[:20] in (bytes(20), b"\xff" * 20):
            raise FormatError("M2 protected hash slot is blank after commit")
        commit.state["hash_changed"] = after_hash[:20] != original_hash[:20]
        if hash_input(original) != hash_input(expected) and not commit.state["hash_changed"]:
            raise FormatError("M2 protected bytes changed but device hash did not change")
        commit.state["after_flash"] = {f"{area}:{page:04x}": value.hex()
                                       for (area, page), value in after.items()}
        commit.checkpoint("post-write-hash-check")
        commit.request(0x7B, 1, name="after-hash-check")
    commit.state["device_hash_check_verified"] = True
    commit.state["protected_pages_verified"] = True
    commit.state["flash_target_readback_verified"] = True
    verify_raw_readback(commit, bank, offset, data, "committed-readback",
                        "M2 final raw readback differs")
    commit.state["target_readback_verified"] = True
    commit.leave()
    commit.state["complete"] = True
    commit.result["commit_verified"] = True
    commit.checkpoint("complete")
