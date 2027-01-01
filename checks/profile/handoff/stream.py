# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

"""One end of a stream between two nodes, every time in it on this machine's own monotonic clock.

stream.py now            prints the monotonic and the wall clock in nanoseconds, read together
stream.py run OWN PEER NUMBER
                         binds OWN and makes arrived, then once the file go is there sends PEER a datagram every 10 ms
                         until it is ended, appending each send's time to sent and each arrival's sequence and time to
                         arrived, all in the working directory
                         every datagram holds NUMBER, and one of another run that arrives late is left out
"""

import os
import socket
import sys
import threading
import time
from typing import TextIO

PORT = 7001
EVERY = 0.01
SIZE = 1200


def send(sock: socket.socket, peer: str, run: bytes) -> None:
    with open("sent", "w", buffering=1) as log:
        seq = 0
        while True:
            log.write(f"{time.monotonic_ns()}\n")
            try:
                sock.sendto((run + seq.to_bytes(8)).ljust(SIZE, b"\0"), (peer, PORT))
            # a send the host refuses reads as a datagram lost
            except OSError:
                pass
            seq += 1
            time.sleep(EVERY)


def receive(sock: socket.socket, run: bytes, log: TextIO) -> None:
    while True:
        payload = sock.recv(SIZE)
        at = time.monotonic_ns()
        if payload[:8] == run:
            log.write(f"{int.from_bytes(payload[8:16])} {at}\n")


if sys.argv[1] == "now":
    print(time.monotonic_ns(), time.time_ns())
else:
    own, peer, number = sys.argv[2:]
    run = int(number).to_bytes(8)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((own, PORT))
    # arrived is there once the socket is, so a peer told to go never sends to a port nothing holds
    log = open("arrived", "w", buffering=1)
    while not os.path.exists("go"):
        time.sleep(0.01)
    threading.Thread(target=send, args=(sock, peer, run), daemon=True).start()
    receive(sock, run, log)
