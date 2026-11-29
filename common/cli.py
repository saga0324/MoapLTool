import argparse
from pathlib import Path
import sys
import traceback
import warnings

from common.io import print_status


def show_warning(message, category, filename, lineno, file=None, line=None):
    formatted = warnings.formatwarning(message, category, filename, lineno, line)
    print_status(formatted.rstrip('\n'), file=sys.stderr if file is None else file, ok=False)


def error_text(error):
    return str(error) or type(error).__name__


def print_cli_error(error, *, verbose=False):
    if verbose and sys.exc_info()[0] is not None:
        message = traceback.format_exc().rstrip()
    else:
        message = error_text(error)
    print_status(message, file=sys.stderr, ok=False)


def run_cli(main):
    try:
        with warnings.catch_warnings():
            warnings.showwarning = show_warning
            return main()
    except SystemExit as error:
        if error.code is None or isinstance(error.code, int):
            raise
        print_status(error.code, file=sys.stderr, ok=False)
        return 1
    except KeyboardInterrupt:
        print_status('Interrupted', file=sys.stderr, ok=False)
        return 130
    except Exception as error:
        verbose = any(flag in sys.argv[1:] for flag in ("-v", "--verbose"))
        print_cli_error(error, verbose=verbose)
        return 1


def new_write(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)


def usb_id(text):
    try:value=int(text,0)
    except ValueError as e:raise argparse.ArgumentTypeError('USB ID must be decimal or 0x-prefixed hex') from e
    if not 0<=value<=65535:raise argparse.ArgumentTypeError('USB ID must be in 0..65535')
    return value


class SavedConsole:
    def __init__(self, original, file):
        self.original = original
        self.file = file
        self._skip_progress_newline = False

    def write(self, text):
        if text:
            if '\r' in text or '\x1b' in text:
                self._skip_progress_newline = True
            elif self._skip_progress_newline and not text.strip('\n'):
                pass
            else:
                self._skip_progress_newline = False
                self.file.write(text)
                self.file.flush()
        return self.original.write(text)

    def flush(self):
        self.original.flush()
        self.file.flush()

    def __getattr__(self, name):
        return getattr(self.original, name)

OFFLINE_PDTF = frozenset(("unpack", "inspect", "prepare-restore",
                          "cpsencode", "cpsdecode", "encrypt", "decrypt"))
MODEL_PDTF = frozenset(("backup", "unpack", "inspect", "prepare-restore",
                        "restore", "cpsencode", "cpsdecode"))


def require_usb_ids(args, parser=None):
    try:
        values = (getattr(args, "vid", None), getattr(args, "pid", None))
        if any(type(value) is not int or not 0 <= value <= 0xFFFF for value in values):
            raise ValueError("USB operations require --vid and --pid (0..0xFFFF)")
        return values
    except ValueError as error:
        if parser is not None:
            parser.error(str(error))
        raise


def device_arguments(argv, prog=None):
    flags = argparse.ArgumentParser(prog=prog, add_help=False, allow_abbrev=False)
    flags.add_argument("--vid", type=usb_id)
    flags.add_argument("--pid", type=usb_id)
    args, rest = flags.parse_known_args(argv)
    require_usb_ids(args, flags)
    return ["--vid", hex(args.vid), "--pid", hex(args.pid), *rest]
