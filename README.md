# rpcinfo

Minimal `rpcinfo`-compatible utility implemented in Python 3.

## Features

- Dump RPC program registrations from `rpcbind` or `portmapper`
- Probe a specific RPC program and version with the NULL procedure
- Optional SOCKS4 or SOCKS5 proxy support for TCP requests

## Usage

```bash
python3 rpcinfo.py
python3 rpcinfo.py -p
python3 rpcinfo.py -p server.example
python3 rpcinfo.py -T tcp -p server.example
python3 rpcinfo.py -t server.example 100003 3
python3 rpcinfo.py -s 127.0.0.1:1080 -t server.example 100003 3
```

## Options

- `-p [host]`: dump portmapper registrations from `host`; if omitted, uses `localhost`
- `-T tcp|udp`: choose the transport for `-p`
- `-t host program version`: probe a service over TCP
- `-u host program version`: probe a service over UDP
- `-s, --socks host:port`: route TCP requests through a SOCKS4 or SOCKS5 proxy

Running the script without arguments prints the help text.

## Notes

- `--socks` is supported only for TCP-backed operations
- UDP probes and UDP dumps do not use the proxy path
- Actual reachability depends on the remote host exposing `rpcbind` and the target RPC service
