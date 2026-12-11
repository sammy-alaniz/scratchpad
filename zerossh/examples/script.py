"""Send the local shell script to one host."""
import sys
from pathlib import Path

from zerossh import Client

client = Client(sys.argv[1])
script = Path(__file__).with_name("disk_usage.sh")
result = client.run_script(script, args=["/var/log"], check=True)
print(result.stdout, end="")
