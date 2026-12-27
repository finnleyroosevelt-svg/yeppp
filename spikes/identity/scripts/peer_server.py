#!/usr/bin/env python3
"""Peer TCP server for identity experiments.

Runs in the runner peer namespace. Reads one or more newline-terminated
messages per connection and logs every message.
"""
import socket
import sys
import time

def main():
    if len(sys.argv) != 4:
        print("usage: peer_server.py <ip> <port> <log>", file=sys.stderr)
        return 2
    host = sys.argv[1]
    port = int(sys.argv[2])
    log_path = sys.argv[3]
    log = open(log_path, "a", buffering=1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    log.write(f"LISTEN {host}:{port}\n")
    conn_id = 0
    while True:
        conn, addr = srv.accept()
        conn_id += 1
        conn.settimeout(1.0)
        buf = b""
        try:
            while True:
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    break
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    text = line.decode("utf-8", "replace")
                    log.write(
                        f"ACCEPTED conn={conn_id} peer={addr[0]}:{addr[1]} "
                        f"payload=\"{text}\"\n"
                    )
                    try:
                        conn.sendall(f"ACK {text}\n".encode())
                    except OSError:
                        break
        finally:
            conn.close()
    return 0

if __name__ == "__main__":
    sys.exit(main())
