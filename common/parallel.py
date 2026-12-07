from collections import deque
from collections.abc import Sized
from concurrent.futures import ProcessPoolExecutor
import itertools
import os
import sys


def ordered_map(fn, tasks, *, min_parallel=4, max_workers=None):
    """Apply ``fn`` across ``tasks`` in order, using a bounded process pool when worthwhile."""
    it = iter(tasks)
    head = list(itertools.islice(it, min_parallel))
    if not head:
        return
    workers = max_workers or (os.cpu_count() or 1)
    if isinstance(tasks, Sized):
        workers = min(len(tasks), workers)
    main_file = getattr(sys.modules.get('__main__'), '__file__', None)
    if len(head) < min_parallel or workers <= 1 or not main_file or not os.path.isfile(main_file):
        for task in itertools.chain(head, it):
            yield fn(task)
        return
    try:
        pool = ProcessPoolExecutor(max_workers=workers)
    except (OSError, PermissionError):
        for task in itertools.chain(head, it):
            yield fn(task)
        return
    with pool:
        stream = itertools.chain(head, it)
        window = deque()
        limit = workers * 2
        try:
            for _ in range(limit):
                task = next(stream, None)
                if task is None:
                    break
                window.append(pool.submit(fn, task))
            while window:
                fut = window.popleft()
                result = fut.result()
                task = next(stream, None)
                if task is not None:
                    window.append(pool.submit(fn, task))
                yield result
        finally:
            while window:
                window.popleft().cancel()
