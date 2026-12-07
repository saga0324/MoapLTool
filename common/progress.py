from tqdm import tqdm

from common.io import console_text

_disabled = None


def configure(no_progress=False):
    global _disabled
    _disabled = True if no_progress else None


def bar(*, desc, no_progress=False, **kwargs):
    options = {'disable': True if no_progress else _disabled, 'dynamic_ncols': True, 'mininterval': 0.15}
    options.update(kwargs)
    return tqdm(desc=console_text(desc), **options)


def track(items, *, desc, total=None, unit='CP'):
    with bar(total=len(items) if total is None else total, desc=desc, unit=unit) as progress:
        for item in items:
            yield item
            progress.update(1)


class TransferProgress:
    def __init__(self, desc, total=None):
        self.confirmed = bar(total=total, desc=desc, unit='CP', position=0)
        self.current = bar(total=0, desc='Current CP', unit='B', unit_scale=True,
                           unit_divisor=1024, position=1, leave=False)
        self.completed = 0
        self.total_bytes = 0
        self.closed = False

    def start(self, number, size):
        self.current.reset(total=size)
        self.current.set_description_str(console_text(f'CP {number}'))
        self.current.set_postfix_str('transferring', refresh=False)

    def advance(self, size):
        self.total_bytes += size
        self.current.update(size)

    def waiting(self):
        self.current.set_postfix_str('awaiting write ACK')

    def confirm(self):
        self.completed += 1
        if self.confirmed.total is None:
            self.confirmed.set_postfix_str(f'{self.total_bytes / (1024 * 1024):.2f} MiB', refresh=False)
        self.confirmed.update(1)
        self.current.set_postfix_str('confirmed', refresh=True)

    def event(self, event, fields):
        if event == 'export_length' and fields.get('valid'):
            self.start(self.completed + 1, fields['length'])
        elif event == 'omf_message' and (fields.get('group'),fields.get('command')) == (126,11):
            self.advance(len(fields['payload_hex']) // 2)
        elif event == 'artifact' and fields.get('file','').startswith('cp-') and fields['file'].endswith('.bin'):
            self.confirm()

    def close(self):
        if not self.closed:
            self.current.close()
            self.confirmed.close()
            self.closed = True

    def __enter__(self): return self
    def __exit__(self,*exc): self.close()
