#!/usr/bin/env python3
"""Transparent TCP fault proxy for replication retry and clock-skew E2E.

Control directives:
  threshold=<bytes>   cut one connection that relays at least that many client
                      bytes (both directions) and remove the control file.
  delay_next_ms=<ms>  delay the next upstream client chunk once, log DELAY, and
                      remove the control file.

Every injected fault or delay is logged.
"""
import os
import socket
import sys
import threading
import time

listen_host, listen_port, target_host, target_port, control_file, log_file = sys.argv[1:7]
listen_port = int(listen_port)
target_port = int(target_port)
log_lock = threading.Lock()
control_lock = threading.Lock()


def log(message):
    with log_lock:
        with open(log_file, "a", encoding="utf-8") as handle:
            handle.write(message + "\n")
            handle.flush()


def control_directives():
    try:
        with open(control_file, encoding="utf-8") as handle:
            text = handle.read()
    except FileNotFoundError:
        return {}
    except OSError:
        return {}
    directives = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            directives[key.strip()] = value.strip()
    return directives


def threshold_value():
    with control_lock:
        directives = control_directives()
        raw = directives.get("threshold")
        if raw is not None:
            try:
                value = int(raw)
                if value > 0:
                    return value
            except ValueError:
                pass
    return None


def take_delay_ms():
    with control_lock:
        directives = control_directives()
        raw = directives.get("delay_next_ms")
        if raw is None:
            return None
        try:
            value = int(raw)
        except ValueError:
            value = 0
        try:
            os.remove(control_file)
        except FileNotFoundError:
            pass
        if value > 0:
            return value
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
                if armed:
                    delay_ms = take_delay_ms()
                    if delay_ms is not None:
                        log(f"DELAY ms={delay_ms} bytes={total}")
                        time.sleep(delay_ms / 1000.0)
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
