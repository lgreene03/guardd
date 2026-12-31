"""A stand-in listener for the footholds check (footholds-check.sh).

It binds a TCP socket, listening, and a UDP socket at ADDRESS and PORT, prints
"listening", and waits. It never accepts a connection or reads a datagram, so
whatever reaches it gets nothing. It stands in for a server the developer left
listening, so the exposure inventory can be checked without downloading one.

Usage: python3 -I stand-in-listener.py ADDRESS PORT
"""

import socket
import sys
import time


def main() -> None:
    address, port = sys.argv[1], int(sys.argv[2])
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    tcp = socket.socket(family, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((address, port))
    tcp.listen(1)
    udp = socket.socket(family, socket.SOCK_DGRAM)
    udp.bind((address, port))
    print("listening", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
