"""Run a command on one SSH alias."""
import sys

from zerossh import Client

client = Client(sys.argv[1])
result = client.run(["uname", "-r"], check=True)
print(result.stdout, end="")
