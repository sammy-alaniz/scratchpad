"""Copy a local file to a specified remote path and download a copy."""
import argparse

from zerossh import Client

parser = argparse.ArgumentParser(description="Replace both destination files on success.")
parser.add_argument("host")
parser.add_argument("source")
parser.add_argument("remote")
parser.add_argument("copy")
args = parser.parse_args()

client = Client(args.host)
upload = client.put(args.source, args.remote)
download = client.get(args.remote, args.copy)
print("Uploaded", upload.bytes_transferred, "bytes")
print("Downloaded", download.bytes_transferred, "bytes")
