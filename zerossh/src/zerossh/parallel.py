from concurrent.futures import ThreadPoolExecutor
from threading import Event

from .arguments import _arg_number, _arg_sequence, _arg_timeout
from .models import HostOutcome, OperationCancelled


class _ParallelStop:
    def __init__(self, external):
        self.external = external
        self.internal = Event()

    def is_set(self):
        return self.internal.is_set() or (self.external is not None and self.external.is_set())


def run_many(clients, command, *, max_workers=8, cancel=None, **options):
    """Run the same literal command in input order, capturing per-host failures."""
    _arg_number(max_workers, "max_workers", integer=True)
    _arg_timeout(options.get("timeout", 60))
    command = _arg_sequence(command)
    clients = tuple(clients)
    stop = _ParallelStop(cancel)

    def worker(index):
        client = clients[index]
        try:
            if stop.is_set():
                raise OperationCancelled("operation cancelled before launch")
            result = client.run(command, cancel=stop, **options)
            return HostOutcome(index, client.host, result=result)
        except Exception as exc:
            return HostOutcome(index, client.host, error=exc)

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        try:
            return list(pool.map(worker, range(len(clients))))
        except BaseException:
            stop.internal.set()
            raise
