#!/usr/bin/env python3
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from common.io import configure_logging, print_status
from common.cli import OFFLINE_PDTF, device_arguments, run_cli
ROUTES = {
    ("nec", "pdtf"): "function/nec_pdtf.py",
    ("panasonic", "pdtf"): "function/panasonic_pdtf.py",
    ("panasonic", "nv"): "function/panasonic_nv.py",
    ("panasonic", "dump"): "function/panasonic_dump.py",
    ("panasonic", "sdbackup"): "function/panasonic_sdbackup.py",
    ("panasonic", "sdrestore"): "function/panasonic_sdrestore.py",
    ("panasonic", "ramdump"): "function/panasonic_ramdump.py",
    ("nec", "version"): "function/nec_version.py",
    ("panasonic", "version"): "function/panasonic_version.py",
    ("panasonic", "readnand"): "function/panasonic_readnand.py",
    ("nec", "nv"): "function/nec_nv.py",
    ("nec", "nand"): "function/nec_nand.py",
    ("nec", "ram2sd"): "function/nec_ram2sd.py",
    ("nec", "nand2sd"): "function/nec_nand2sd.py",
    ("nec", "logdump"): "function/nec_logdump.py",
}


def run_script(route, argv):
    relative = ROUTES[route]
    old_argv = sys.argv
    sys.argv = ["MoapLTool.py " + " ".join(route), *argv]
    try:
        runpy.run_module(relative[:-3].replace("/", "."), run_name="__main__")
        return 0
    except SystemExit as exc:
        if exc.code is None:
            return 0
        if isinstance(exc.code, int):
            return exc.code
        print_status(exc.code, file=sys.stderr, ok=False)
        return 1
    finally:
        sys.argv = old_argv


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    configure_logging(any(flag in args for flag in ("-savelog", "--savelog")))
    args = [arg for arg in args if arg not in ("-savelog", "--savelog")]
    if not args or args[0] in ("-h", "--help"):
        print("usage: MoapLTool.py <vendor> <tool> [options]")
        print()
        for vendor in ("nec", "panasonic"):
            names = ", ".join(sorted(tool for brand, tool in ROUTES if brand == vendor))
            print(f"  {vendor}: {names}")
        print()
        print("Help: python MoapLTool.py <vendor> <tool> [<action>] --help")
        print("USB: --vid VID --pid PID   |   Diagnostic logs: -savelog   |   Vintage Protocol: --vintage")
        return 0
    key = tuple(args[:2])
    if key not in ROUTES:
        command = " ".join(key)
        if len(key) == 1 and command in ("nec", "panasonic"):
            message = f"missing tool for {command}"
        else:
            message = f"unknown command: {command}"
        print("usage: MoapLTool.py <vendor> <tool> [options]", file=sys.stderr)
        print(f"MoapLTool.py: error: {message}", file=sys.stderr)
        return 2
    rest = args[2:]
    action_tokens = [tok for tok in rest if tok != "--vintage"]
    offline = key[1] == "pdtf" and bool(action_tokens) and action_tokens[0] in OFFLINE_PDTF
    if not offline and not any(word in ("-h", "--help") for word in rest):
        rest = device_arguments(rest, prog=f"MoapLTool.py {' '.join(key)}")
    return run_script(key, rest)


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
