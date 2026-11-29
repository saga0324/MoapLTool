import argparse
from contextlib import contextmanager
import struct
import time

from protocol.omf.diagnostic import DiagnosticError, DiagnosticSession, checked_data, save_report

MODE_FLAG_OFFSET = 10501
VINTAGE_MODE_FLAG_OFFSET = 0x56B5


def is_vintage(args):
    return bool(getattr(args, 'vintage', False))


def add_vintage_argument(parser, *, default=argparse.SUPPRESS):
    parser.add_argument(
        '--vintage',
        action='store_true',
        default=default,
        help='use older Panasonic OMF/DTM protocol (e.g. P903i generation)',
    )


def mode_flag_offset(args=None, *, vintage=None):
    use_vintage = is_vintage(args) if vintage is None else bool(vintage)
    return VINTAGE_MODE_FLAG_OFFSET if use_vintage else MODE_FLAG_OFFSET


def reconnect_after_mode_change(session, state):
    state['usb_reconnect_attempted'] = True
    args, log = session.args, session.log
    session.__exit__(OSError, None, None)
    deadline = time.monotonic()+90
    last_error = None
    while time.monotonic() < deadline:
        reset = getattr(session, 'reset_after_mode_change', None)
        if reset is None:
            DiagnosticSession.__init__(session,args,log)
        else:
            reset(args, log)
        try:
            session.__enter__()
            state['usb_reconnected'] = True
            return
        except (OSError, RuntimeError, ValueError) as error:
            last_error = repr(error)
            if 'matching devices' in str(error) and 'Found 0 matching devices' not in str(error):
                raise
            time.sleep(1)
    raise DiagnosticError('native mode USB reconnection timed out: '+str(last_error))


@contextmanager
def test_mode_operation(session, result, folder, *, normal_after=False, shutdown_on_exit=False):
    state = result['test_mode'] = {'entry_attempted': False, 'exit_confirmed': False,
                                   'operation_reply_observed': False}
    def checkpoint():
        if folder is not None:
            save_report(folder/'result.log', result)
    def exchange(*args, **kwargs):
        return getattr(session, 'mode_exchange', session.exchange)(*args, **kwargs)
    vintage = is_vintage(getattr(session, 'args', None))
    flag_offset = mode_flag_offset(vintage=vintage)

    def read_flag():
        return checked_data(exchange(0, 2, b'\x00' + struct.pack('<HH', flag_offset, 1)), 1).hex()

    def query(expected=None):
        deadline = time.monotonic()+30
        while True:
            try:
                row = exchange(0x40,0,b'\x02',accepted_statuses=(1,2) if expected is None else (1,2,0xFFFF))
            except (OSError, TimeoutError) as error:
                if expected is None or time.monotonic() >= deadline:
                    raise
                state.setdefault('transition_query_errors', []).append(repr(error))
                checkpoint()
                reconnect_after_mode_change(session, state)
                if time.monotonic() >= deadline:
                    raise DiagnosticError('native mode transition status timed out') from error
                continue
            checked_data(row,0)
            if expected is None or row['status'] == expected:
                return row['status']
            if time.monotonic() >= deadline:
                raise DiagnosticError('native mode transition did not settle to '+str(expected))
            time.sleep(1)
    state['mode_flag_offset'] = flag_offset
    state['mode_flag_before'] = read_flag()
    if state['mode_flag_before'] != '00':
        checkpoint()
        label = f'Mode flag (0x{flag_offset:04X})' if vintage else 'NV474'
        raise DiagnosticError(f'{label} is not idle (00)')
    state['mode_before'] = query()
    checkpoint()
    entered = False
    try:
        if state['mode_before'] == 1:
            state['entry_attempted'] = True
            checkpoint()
            try:
                checked_data(exchange(0x40,1,timeout=90),0)
            except OSError as error:
                state['entry_usb_disconnect'] = repr(error)
                checkpoint()
                reconnect_after_mode_change(session,state)
            entered = True
            state['mode_after_entry'] = query(expected=2)
            state['mode_flag_after_entry'] = read_flag()
            checkpoint()
            if state['mode_after_entry'] != 2 or state['mode_flag_after_entry'] != '00':
                raise DiagnosticError('native test-mode state did not match the completed transition')
            state['entry_confirmed'] = True
        else:
            state['existing_test_mode_preserved'] = not normal_after
        completed_before = session.last_completed
        try:
            yield
        finally:
            state['operation_reply_observed'] = (
                session.last_completed != completed_before
                and not session.request_pending)
    finally:
        if entered or normal_after and state['mode_before'] == 2:
            if state['operation_reply_observed']:
                try:
                    checked_data(exchange(0x40,2,timeout=90),0)
                    if shutdown_on_exit:
                        session.shutdown_acknowledged = True
                        state['exit_confirmed'] = True
                        state['exit_confirmation'] = '40/02 success reply'
                    else:
                        state['mode_after_exit'] = query(expected=1)
                except OSError as error:
                    state['exit_usb_disconnect'] = repr(error)
                    checkpoint()
                    reconnect_after_mode_change(session,state)
                    state['mode_after_exit'] = query(expected=1)
                if not getattr(session, 'shutdown_acknowledged', False):
                    state['mode_flag_after_exit'] = read_flag()
                    state['exit_confirmed'] = state['mode_after_exit'] == 1 and state['mode_flag_after_exit'] == state['mode_flag_before']
                checkpoint()
                if not state['exit_confirmed']:
                    raise DiagnosticError('native normal-mode exit could not be verified')
            else:
                state['exit_deferred'] = 'operation completion unknown'
        checkpoint()
