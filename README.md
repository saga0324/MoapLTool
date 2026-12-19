# MoapLTool

`MoapLTool` is a command-line utility for NEC and Panasonic **MOAP(Linux)** feature phones.

## Features

* **Backup Management & Editing**: Backup, unpack, inspect, edit, prepare restore plans, and restore NEC `PDTF` and Panasonic `DTM` archives.
* **CP & Cryptographic Tools**: Encode or decode local CP files and run raw MISTY1 CBC encryption and decryption locally.
* **Migration & Device Control**: Query IMEI, readiness, size estimate, and migration ID; manage the NEC handset clock, user reset, and system initialization.
* **Version Queries & Comparison**: Read NEC and Panasonic model/software versions.
* **Low-Level Memory & Flash Dumping**: Read, dump, and write raw NV memory (`acpu`, `ccpu`, `noclear`); dump NEC NAND (main/OOB with resume) and Panasonic NAND volumes or ranges with optional OOB, physical RAM, and eMMC sectors.
* **SD Card Operations**: Export NEC RAM, NAND, and diagnostic logs to the handset SD card, and run native Panasonic handset SD backup and restore.
* **Legacy Protocol Support**: Support older OMF/DTM protocol generations (such as the 901i Series) via an explicit `--vintage` switch.

## Requirements

* Python **3.10** or newer
* `pyusb` and `tqdm`
* A working `libusb` backend

```bash
python3 -m pip install -r requirements.txt
```

## General

### 1. Viewing Help
```bash
python3 MoapLTool.py --help
python3 MoapLTool.py <vendor> <tool> --help
python3 MoapLTool.py <vendor> <tool> <action> --help
```

### 2. Vendor, Model & Vintage Mode
* **`VENDOR`**: Specify `nec` or `panasonic`.
* **Device/Model Selection (Case-Sensitive)**: CP and backup/restore/archive operations require an explicit, case-sensitive `--device` or `--model` (for example, `N01G` or `DOCOMO/P01H/n`).
* **Vintage Mode**: Pass `--vintage` explicitly for vintage models like the 901i Series.
* **NV Write for NEC Platform**: Pass `--m1` (e.g. N703iD) or `--m2` (e.g. N-06A) with `nec nv` (`--m1`, `--m2`, and `--vintage` are mutually exclusive).

### 3. Common USB Flags
Common flags across USB commands include:
* `-savelog`: Save execution logs (accepted anywhere after `MoapLTool.py`).
* `--no-progress`: Disable progress output.
* `--verbose` (or `-v` in `pdtf`): Enable verbose output.

---

## Functions

### 1. PDTF / DTM Archive Backup, Editing & Restore

The full workflow covers backing up, inspecting, unpacking, preparing a restore plan (`prepare-restore`), and restoring (`restore`):

```bash
python3 MoapLTool.py VENDOR pdtf backup --device MODEL --vid VID --pid PID --output backups/phone
python3 MoapLTool.py VENDOR pdtf inspect backups/phone --device MODEL
python3 MoapLTool.py VENDOR pdtf unpack backups/phone.capture --device MODEL --output backups/unpacked
python3 MoapLTool.py VENDOR pdtf prepare-restore backups/phone --device MODEL --output plans/phone
python3 MoapLTool.py VENDOR pdtf restore plans/phone --device MODEL --vid VID --pid PID --yes
```

For NEC PDTF, `--pacing {auto,balanced,fast,conservative}` controls fragment size and USB burst pacing.

**Directory Layout & In-Place Editing** (edit files directly in the backup directory and re-run `prepare-restore`; **there is no separate `build` step**):
* **NEC Backups**: Expose editable `bss.bin`, `eeprom.bin`, `home.tar`, `data.tar`, and (on 5-object handsets) `contents3.tar`.
* **Panasonic Backups**: Expose an editable `files/` tree alongside `eeprom.bin` and `no_clear_bss.bin` (if OS symlinks are unavailable, such as on Windows, symlinks are stored in `symlinks.json` and restored transparently by `prepare-restore`).

---

### 2. Local CP Encoding/Decoding & MISTY1 CBC Encryption

```bash
# CP encoding and decoding
python3 MoapLTool.py VENDOR pdtf cpsencode plain.bin --model MODEL --id KEITAIWORLD --output data.cp
python3 MoapLTool.py VENDOR pdtf cpsdecode data.cp --model MODEL --id KEITAIWORLD --output decoded.bin

# Raw MISTY1 CBC encryption and decryption
python3 MoapLTool.py VENDOR pdtf encrypt plain.bin --key KEY_HEX --iv IV_HEX --output cipher.bin
python3 MoapLTool.py VENDOR pdtf decrypt cipher.bin --key KEY_HEX --iv IV_HEX --output plain.bin
```

---

### 3. Migration Queries, Clock & Initialization Actions

General migration queries and actions:

```bash
python3 MoapLTool.py VENDOR pdtf imei --vid VID --pid PID
python3 MoapLTool.py VENDOR pdtf ready --vid VID --pid PID
python3 MoapLTool.py VENDOR pdtf estimate --vid VID --pid PID
python3 MoapLTool.py VENDOR pdtf id-set --id YOUR_ID --mode export --hold-seconds 5 --vid VID --pid PID
python3 MoapLTool.py VENDOR pdtf reset --vid VID --pid PID --yes
python3 MoapLTool.py VENDOR pdtf initialize --vid VID --pid PID --yes
```

Additional NEC `pdtf` commands for export/import preparation, clock management, and ID clearing:

```bash
python3 MoapLTool.py nec pdtf ready --prepare export --vid VID --pid PID
python3 MoapLTool.py nec pdtf time-read --vid VID --pid PID
python3 MoapLTool.py nec pdtf time-set 2026-11-04T12:00:00 --vid VID --pid PID --yes
python3 MoapLTool.py nec pdtf id-clear --vid VID --pid PID
```

> **Note**: `reset`, `initialize`, and `time-set` modify device state or user data. Double-check target device parameters before running them.

---

### 4. Get Software Versions

```bash
python3 MoapLTool.py nec version --vid VID --pid PID
python3 MoapLTool.py nec version --vid VID --pid PID --vintage
python3 MoapLTool.py panasonic version --vid VID --pid PID
python3 MoapLTool.py panasonic version --vid VID --pid PID --compare pre --expected-hex VERSION_HEX
```

---

### 5. Raw NV Read, Dump & Write

* **NEC NV**: `--bank acpu|ccpu|noclear` is required for `read` and `write`; `page` reads a physical AP EEPROM page.
* **Panasonic NV**: `--bank acpu|ccpu|noclear` is required for `read`, `dump`, and `write`.

```bash
# NEC OMAP NV
python3 MoapLTool.py nec nv --vid VID --pid PID read --bank acpu OFFSET LENGTH
python3 MoapLTool.py nec nv --vid VID --pid PID page PAGE_NUMBER
python3 MoapLTool.py nec nv --vid VID --pid PID write --bank ccpu OFFSET HEX_BYTES --yes

# NEC M1 / M2 NOR NV
python3 MoapLTool.py nec nv --vid VID --pid PID --m1 read --bank ccpu OFFSET LENGTH
python3 MoapLTool.py nec nv --vid VID --pid PID --m1 write --bank ccpu OFFSET HEX_BYTES --yes
python3 MoapLTool.py nec nv --vid VID --pid PID --m1 page PAGE_NUMBER
python3 MoapLTool.py nec nv --vid VID --pid PID --m2 read --bank ccpu OFFSET LENGTH
python3 MoapLTool.py nec nv --vid VID --pid PID --m2 write --bank ccpu OFFSET HEX_BYTES --yes
python3 MoapLTool.py nec nv --vid VID --pid PID --m2 page PAGE_NUMBER

# Panasonic NV
python3 MoapLTool.py panasonic nv --vid VID --pid PID --bank ccpu read OFFSET LENGTH
python3 MoapLTool.py panasonic nv --vid VID --pid PID --bank noclear dump 0 --output noclear.bin
python3 MoapLTool.py panasonic nv --vid VID --pid PID --bank ccpu write OFFSET HEX_BYTES --yes
```

---

### 6. NAND, Physical RAM & eMMC Dumping

#### NEC NAND Dump
Supports `--command 13` (physical) or `40` (mapped), `--area main|oob|both`, and `--resume`:

```bash
python3 MoapLTool.py nec nand --vid VID --pid PID --start-block 0 --pages 1 --area both
python3 MoapLTool.py nec nand --vid VID --pid PID --start-block 0 --blocks 64 --area both --command 13 --output dumps/nec --resume
```

#### Panasonic NAND / RAM / eMMC Dump

```bash
python3 MoapLTool.py panasonic readnand --vid VID --pid PID --address ADDRESS_HEX --length LENGTH_HEX
python3 MoapLTool.py panasonic ramdump --vid VID --pid PID --address ADDRESS_HEX --length LENGTH_HEX --output ram.bin
python3 MoapLTool.py panasonic dump --vid VID --pid PID emmc-dump --start-lba 0 --sectors 16 --output emmc.bin
```

**Panasonic Multi Bank OneNAND**
```bash
python3 MoapLTool.py panasonic readnand --vid VID --pid PID --volume 0 --full --output dumps/vol0.bin
python3 MoapLTool.py panasonic readnand --vid VID --pid PID --volume 1 --full --output dumps/vol1.bin
python3 MoapLTool.py panasonic readnand --vid VID --pid PID --volume 1 --address 920000 --length 5e0000 --output dumps/root.bin --oob dumps/root.oob --interval 0
```

---

### 7. SD Card Backup, Restore & Log Export

#### Panasonic Native Handset SD Backup & Restore
`sdbackup` `--scope` accepts `all`, `directories`, `noclear`, `mdb`, or one or more of:
`userdata`, `history`, `contents0`, `contents1`, `contents2`, `phonebook`, `contents3`, `preinstall`.

```bash
python3 MoapLTool.py panasonic sdbackup --vid VID --pid PID --scope all
python3 MoapLTool.py panasonic sdbackup --vid VID --pid PID --scope phonebook history
python3 MoapLTool.py panasonic sdrestore --vid VID --pid PID
```

#### NEC Export of RAM, NAND & Diagnostic Logs to Handset SD Card

```bash
python3 MoapLTool.py nec ram2sd --vid VID --pid PID --address ADDRESS --length LENGTH --slot 1
python3 MoapLTool.py nec nand2sd --vid VID --pid PID --start-block 0 --pages 64 --format binary --slot 2
python3 MoapLTool.py nec logdump config --vid VID --pid PID
python3 MoapLTool.py nec logdump export --kind full --vid VID --pid PID
```
