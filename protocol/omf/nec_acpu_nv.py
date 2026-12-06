from crypto.misty1 import FormatError

ACPU_LIMIT = 0x9000
NOR_ACPU_LIMIT = 0x6000
VINTAGE_ACPU_LIMIT = 0x4000
MAX_FRAGMENT = 0x100
MANAGED_RANGES = ((0x5C00, 0x5C30), (0x8000, 0x80A0), (0x8E00, 0x8E50))
M2_MANAGED_RANGES = ((0x5C00, 0x5C20),)


def validate_acpu_range(offset, length, *, write=False, vintage=False, m1=False, m2=False):
    limit = NOR_ACPU_LIMIT if (m1 or m2) else VINTAGE_ACPU_LIMIT if vintage else ACPU_LIMIT
    if (type(offset) is not int or type(length) is not int or
            not 0 <= offset < offset + length <= limit or
            not 1 <= length <= MAX_FRAGMENT):
        raise ValueError(f"ACPU raw range must fit 0x0000..{limit - 1:#06x} and 1..256 bytes")
    managed = () if (vintage or m1) else M2_MANAGED_RANGES if m2 else MANAGED_RANGES
    if write and any(offset < end and start < offset + length for start, end in managed):
        raise ValueError("ACPU write overlaps device-managed hash/backup bytes")


def expected_acpu_pages(original, offset, data):
    expected = {}
    changed = False
    for key, hex_data in original.items():
        page = int(key, 16)
        before = bytes.fromhex(hex_data)
        value = bytearray(before)
        for address in range(max(offset, page * 16),
                             min(offset + len(data), page * 16 + 16)):
            value[address - page * 16] = data[address - offset]
        expected[key] = bytes(value).hex()
        indices = range(16) if page == 1 else (15,)
        changed |= any(before[i] != value[i] for i in indices)
    return expected, changed


def write_acpu(commit, offset, data, before):
    validate_acpu_range(offset, len(data), write=True)
    if not before or len(before) != len(data):
        raise ValueError("ACPU before-image must match the nonempty write length")
    commit.state["bank"] = "acpu"
    commit.enter()
    commit.checkpoint("pre-write-hash-check")
    commit.request(0x7B, 1, name="before-hash-check")
    ccpu_pages, original_hash = commit.snapshot("before-protected")
    original_acpu = commit.state["before-protected"]["acpu_pages"]
    expected_acpu, hash_must_change = expected_acpu_pages(original_acpu, offset, data)
    for address, value in enumerate(before, offset):
        key = f"{address // 16:04x}"
        if key in original_acpu and bytes.fromhex(original_acpu[key])[address % 16] != value:
            raise FormatError("raw ACPU bytes disagree with protected page layout")
    commit.checkpoint("recheck-original-before-write")
    if commit.raw_read("acpu", offset, len(before), "pre-write-original") != before:
        raise FormatError("ACPU original changed before write")
    if data == before:
        commit.state["write_skipped_unchanged"] = True
    else:
        commit.checkpoint("write-nv")
        commit.result["device_write_attempted"] = True
        commit.log.result("result.log", commit.result)
        payload = b"\0" + offset.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
        commit.request(0, 1, payload, name="write-acpu")
        commit.result["device_write_acknowledged"] = True
        commit.checkpoint("immediate-readback")
        actual = commit.raw_read("acpu", offset, len(data), "readback")
        commit.result["readback_hex"] = actual.hex()
        if actual != data:
            raise FormatError("ACPU write acknowledged but immediate readback differs")
        commit.result["readback_verified"] = True
        commit.checkpoint("recalculate-hash-and-backup")
        commit.state["hash_write_attempted"] = True
        commit.request(0x7B, 0, name="write-device-hash")
        commit.state["hash_write_acknowledged"] = True
        commit.checkpoint("force-write")
        commit.state["force_write_attempted"] = True
        commit.request(0x4F, 0x24, name="force-nvm-write")
        commit.state["force_write_acknowledged"] = True
    commit.checkpoint("verify-protected-pages-and-hash")
    after_ccpu, after_hash = commit.snapshot("after-protected")
    if after_ccpu != ccpu_pages:
        raise FormatError("protected CCPU pages changed during ACPU write")
    if commit.state["after-protected"]["acpu_pages"] != expected_acpu:
        raise FormatError("protected ACPU pages differ from the requested modification")
    commit.state["hash_changed"] = after_hash != original_hash
    if hash_must_change and after_hash == original_hash:
        raise FormatError("protected ACPU bytes changed but device hash did not change")
    commit.request(0x7B, 1, name="after-hash-check")
    commit.state["protected_pages_verified"] = True
    commit.state["primary_backup_verified"] = True
    commit.state["device_hash_check_verified"] = True
    commit.checkpoint("post-commit-readback")
    actual = commit.raw_read("acpu", offset, len(data), "committed-readback")
    commit.result["readback_hex"] = actual.hex()
    commit.result["readback_verified"] = actual == data
    if actual != data:
        raise FormatError("ACPU changed after commit; final readback differs")
    commit.state["target_readback_verified"] = True
    commit.leave()
    if commit.owns_mode and not getattr(commit.link, "shutdown_acknowledged", False):
        actual = commit.raw_read("acpu", offset, len(data), "normal-mode-readback")
        commit.result["readback_hex"] = actual.hex()
        commit.state["normal_mode_readback_verified"] = actual == data
        if actual != data:
            raise FormatError("ACPU differs after return to normal mode")
    if getattr(commit.link, "shutdown_acknowledged", False):
        commit.state["normal_mode_readback_verified"] = False
        commit.state["normal_mode_readback_deferred"] = "handset rebooted after exit"
    commit.state["complete"] = True
    commit.result["commit_verified"] = True
    commit.checkpoint("complete")


def write_vintage_acpu(commit, offset, data, before):
    validate_acpu_range(offset, len(data), write=True, vintage=True)
    if not before or len(before) != len(data):
        raise ValueError("ACPU before-image must match the nonempty write length")
    commit.state.update({
        "bank": "acpu",
        "vintage": True,
        "hash_commit_used": False,
        "persistence_verified": False,
        "power_cycle_persistence_verified": False,
    })
    commit.enter()
    commit.checkpoint("recheck-original-before-write")
    if commit.raw_read("acpu", offset, len(before), "pre-write-original") != before:
        raise FormatError("ACPU original changed before write")
    if data == before:
        commit.state["write_skipped_unchanged"] = True
        commit.checkpoint("final-readback")
        actual = commit.raw_read("acpu", offset, len(data), "final-readback")
        commit.result["readback_hex"] = actual.hex()
        commit.result["readback_verified"] = actual == data
        if actual != data:
            raise FormatError("ACPU final readback differs")
    else:
        commit.checkpoint("write-nv")
        commit.result["device_write_attempted"] = True
        commit.log.result("result.log", commit.result)
        payload = b"\0" + offset.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
        commit.request(0, 1, payload, name="write-acpu")
        commit.result["device_write_acknowledged"] = True
        commit.checkpoint("immediate-readback")
        actual = commit.raw_read("acpu", offset, len(data), "readback")
        commit.result["readback_hex"] = actual.hex()
        commit.result["readback_verified"] = actual == data
        if actual != data:
            raise FormatError("ACPU write acknowledged but immediate readback differs")
    commit.state["target_readback_verified"] = True
    commit.leave()
    if getattr(commit.link, "shutdown_acknowledged", False):
        commit.state["normal_mode_readback_verified"] = False
        commit.state["normal_mode_readback_deferred"] = "handset rebooted after exit"
    commit.state["complete"] = True
    commit.result["commit_verified"] = False
    commit.checkpoint("complete")
