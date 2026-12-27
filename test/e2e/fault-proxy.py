#!/usr/bin/env python3
"""Transparent TCP fault proxy for replication retry E2E.

When control_file contains ``threshold=<bytes>``, one connection that relays at
least that many client bytes is cut (both directions) and the control file is
removed. Later connections relay normally. Every injected fault is logged.
"""
import os
import socket
import sys
import threading

listen_host, listen_port, target_host, target_port, control_file, log_file = sys.argv[1:7]
listen_port = int(listen_port)
target_port = int(target_port)
log_lock = threading.Lock()


def log(message):
    with log_lock:
        with open(log_file, "a", encoding="utf-8") as handle:
            handle.write(message + "\n")
            handle.flush()


def threshold_value():
    try:
        with open(control_file, encoding="utf-8") as handle:
            text = handle.read().strip()
        if text.startswith("threshold="):
            value = int(text.split("=", 1)[1])
            if value > 0:
                return value
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        pass
    return None


def handle(client):
    try:
        target = socket.create_connection((target_host, target_port), timeout=15)
    except OSError:
        client.close()
        return

    def pump(src, dst, armed):
        total = 0
        threshold = None
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                total += len(data)
                dst.sendall(data)
                if armed and threshold is None:
                    threshold = threshold_value()
                if armed and threshold is not None and total >= threshold and os.path.exists(control_file):
                    try:
                        os.remove(control_file)
                    except FileNotFoundError:
                        pass
                    log(f"FAULT threshold={threshold} bytes={total}")
                    for sock in (client, target):
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        try:
                            sock.close()
                        except OSError:
                            pass
                    return
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    upstream = threading.Thread(target=pump, args=(client, target, True), daemon=True)
    downstream = threading.Thread(target=pump, args=(target, client, False), daemon=True)
    upstream.start()
    downstream.start()
    upstream.join()
    downstream.join(timeout=2)
    for sock in (client, target):
        try:
            sock.close()
        except OSError:
            pass


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((listen_host, listen_port))
server.listen(128)
log(f"LISTEN {listen_host}:{listen_port} -> {target_host}:{target_port}")
while True:
    conn, _ = server.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
