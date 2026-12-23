# NetScope

[![CI](https://github.com/fairooz-rubayet/netscope-network-protocol-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/fairooz-rubayet/netscope-network-protocol-analyzer/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](cpp/pcapinfo.cpp)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**NetScope: a network protocol analyzer for PCAP files**, Ethernet/IPv4/IPv6
parsing, TCP/UDP/ICMP decoding, DNS and HTTP dissection, a Wireshark-style
filter language, protocol statistics, and JSON reports. Offline analysis
needs no privileges or third-party libraries; a C++17 companion tool
(`pcapinfo`) summarises captures natively.

> ⚠️ **Authorised use only.** Analyse only traffic you own or are explicitly
> permitted to inspect. Live capture additionally requires the optional
> `scapy` extra (and Npcap on Windows / CAP_NET_RAW on Linux).

## Quick start

```bash
git clone https://github.com/fairooz-rubayet/netscope-network-protocol-analyzer.git
cd netscope-network-protocol-analyzer
pip install -e ".[test]"   # plain `pip install -e .` skips the test deps

netscope demo                       # synthetic capture, self-checking
netscope sample -o sample.pcap      # write the bundled sample capture
netscope analyze sample.pcap        # human-readable summary
netscope analyze capture.pcap --filter "tcp and port 80" -o report.json
netscope analyze capture.pcap --json | head -50
```

Python API:

```python
from netscope import analyze_pcap

report = analyze_pcap("capture.pcap", filter_expr="udp and dst port 53")
print(report["summary"])                 # packets, bytes, duration, malformed
print(report["protocol_distribution"])   # ethertype / IP / transport / application
print(report["top_talkers"][:3])         # busiest IPs by bytes
```

## How it works

```mermaid
flowchart LR
    A[PCAP file] --> B[pcap.py<br/>global header + records]
    B --> C[parsers.py<br/>Ethernet, VLAN, IPv4/IPv6<br/>TCP, UDP, ICMP, ARP]
    C --> D[dissectors.py<br/>DNS, HTTP]
    C --> E[filters.py<br/>and/or/not/port/host/net]
    D --> F[analyze.py<br/>statistics + JSON report]
    E --> F
    F --> G[CLI summary / JSON export]
```

1. **PCAP reader**, all four classic-PCAP magic variants (µs/ns, either
   byte order), strict truncation checks.
2. **Parsers**, Ethernet (incl. 802.1Q VLAN), Linux cooked/raw/bloopback
   link types, IPv4, IPv6 with extension-header walking, TCP/UDP/ICMP,
   ARP. Malformed frames are flagged per-packet (`malformed`, `errors`)
   instead of aborting the analysis.
3. **Dissectors**, DNS (questions, answers incl. compression pointers,
   A/AAAA/CNAME/NS/MX/TXT/SRV) and HTTP requests/responses (method,
   target, status, key headers).
4. **Filters**, `tcp`, `udp`, `icmp`, `arp`, `dns`, `http`, `ip`,
   `port`/`src port`/`dst port`, `host`/`src host`/`dst host`,
   `net`/`src net`/`dst net` (CIDR), combined with `and`/`or`/`not` and
   parentheses. Example: `udp and dst port 53`, `not arp and host 8.8.8.8`.
5. **Statistics**, packet/byte totals, duration, malformed count,
   protocol distribution at every layer, top talkers by bytes, and a
   per-packet JSON-ready summary.

## Demo output

```text
$ netscope demo
source: .../sample.pcap
packets: 7 (captured 7)
bytes: 544  duration: 0.600s  malformed: 0
ethertypes: IPv4=6, ARP=1
ip protocols: UDP=3, TCP=2, ICMP=1
transport: UDP=3, TCP=2, ICMP=1
application: DNS=2, HTTP=2
top talkers:
  192.168.1.10         6 packets      502 bytes
  93.184.216.34        2 packets      260 bytes
  8.8.8.8              2 packets      130 bytes
  192.168.1.1          2 packets      112 bytes
----------------------------------------------------------------------
DNS: example.com -> 93.184.216.34
HTTP: GET /index.html  |  response 200
filter 'udp and dst port 53': 1 packet(s)
demo OK: all checks passed
```

The sample capture (`netscope sample`, also committed as
`examples/example.pcap`) contains an ARP request, a DNS
query/response, an HTTP request/response, an ICMP echo, and a plain
UDP datagram, all with correct IP/TCP/UDP/ICMP checksums.

## C++ component: `pcapinfo`

`cpp/pcapinfo.cpp` is a dependency-free C++17 summariser (packet/byte
counts and EtherType histogram) sharing the classic-PCAP format:

```bash
cmake -S . -B build && cmake --build build
./build/pcapinfo examples/example.pcap
# packets: 7
# bytes (wire): 628
# ethertypes: ARP=1 IPv4=6

# without CMake (any C++17 compiler):
g++ -std=c++17 -O2 -o pcapinfo cpp/pcapinfo.cpp
```

## Package layout

```
src/netscope/
├── pcap.py       # classic PCAP reader/writer (4 magic variants)
├── parsers.py    # Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP/ARP decoding
├── dissectors.py # DNS + HTTP application dissectors
├── filters.py    # display-filter compiler (and/or/not/port/host/net)
├── analyze.py    # statistics engine + JSON report + summary formatting
├── sample.py     # synthetic capture builder (correct checksums)
└── cli.py        # `netscope analyze|sample|demo|live`
cpp/pcapinfo.cpp  # C++17 companion summariser (CMakeLists.txt at root)
examples/example.pcap
```

## Testing

```bash
pip install -e ".[test]"
pytest
```

**62 tests** cover: PCAP magic/endian variants and truncation errors,
header parsing of every sample packet kind, VLAN-tagged frames, IPv6,
malformed/truncated frame handling, DNS (incl. compression pointers)
and HTTP dissection, every filter primitive plus combinators and
syntax errors, statistics/report shape, JSON serialisability, and CLI
behaviour (including the graceful no-scapy path for `live`).

```bash
# C++ component (CMake ≥ 3.16, any C++17 compiler):
cmake -S . -B build && cmake --build build && ctest --test-dir build
```

CI runs the Python suite on Ubuntu (3.9/3.12) + Windows (3.12) and
builds/tests `pcapinfo` on Ubuntu.

## Limitations and future work

- Classic PCAP only, **PCAPNG** files are not yet supported.
- No TCP stream reassembly or IPv4/IPv6 fragment reassembly; HTTP
  dissection sees individual segment payloads (the sample uses
  single-segment messages).
- IP/TCP/UDP checksums are **not verified** during analysis
  (generation computes them correctly).
- DNS covers common record types; EDNS OPT and exotic types fall back
  to hex. HTTP/2+ and TLS are out of scope (no decryption).
- Live capture is an optional `scapy` extra (`pip install -e ".[live]"`);
  it needs Npcap on Windows or root/CAP_NET_RAW on Linux and was not
  exercised without privileges. Offline analysis is the tested path.
- Linux-cooked/raw link types are parsed at the header level only;
  SLL2 is not yet handled.

## License

[MIT](LICENSE)
