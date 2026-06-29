# fit-isa-icmp-covert-channel

> Transfers an arbitrary file hidden inside encrypted ICMP echo packets (client + server).

## Overview
A **covert channel** that smuggles a file across the network inside **ICMP echo** packets, with the payload **AES-encrypted**. It runs in two modes from a single binary: a sender that reads a file and emits crafted ICMP packets, and a server that sniffs the interface, reassembles and decrypts the data back into the original file.

Built for the course **ISA – Network Applications and Network Administration**.

## Files
- `secret.c` / `secret.h` — sender + listening server
- `Makefile` — build
- `manual.pdf`, `secret.1` — documentation / man page

## Tech
C, raw sockets, libpcap, ICMP, OpenSSL (AES).

## Build & run
```sh
make
sudo ./secret -r <file> -s <host>     # send a file
sudo ./secret -l                       # listen / receive
```

---

*Coursework from FIT VUT / BUT Brno — Faculty of Information Technology. Author: Oliver Golec (`xgolec00`).*
