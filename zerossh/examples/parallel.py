"""Run one command on each SSH alias supplied on the command line."""
import sys

from zerossh import Client, run_many

clients = [Client(host) for host in sys.argv[1:]]
for outcome in run_many(clients, ["hostname"], max_workers=4, check=True):
    if outcome.error:
        print(outcome.host, outcome.error, file=sys.stderr)
    else:
        print(outcome.host, outcome.result.stdout.strip())
