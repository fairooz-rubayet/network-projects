# Network Projects

A small collection of network and network-security tools built from scratch in Python (with a C++17 companion in NetScope). Each project keeps its own history (imported via git subtree), tests, and README.

## Projects

| Project | What it does |
|---|---|
| [
etscope/](netscope/) | Offline PCAP protocol analyzer (Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP, DNS and HTTP dissection, filter language, JSON reports) with a dependency-free C++17 pcapinfo companion. |
| [dnsentinel/](dnsentinel/) | DNS zone-file security auditor (SPF, DMARC, DNSSEC posture, wildcard and TTL checks) with typosquat detection. |
| [wguard/](fwguard/) | Firewall rule analyzer/evaluator with shadow and permissive rule detection. |
| [sentinel/](sentinel/) | Security log analyzer that parses auth/JSON logs and detects brute force, credential stuffing, sudo abuse, and rapid IP changes. |

## Quick start

`ash
# run tests for one project
cd netscope && python -m pytest -q

# or from the repo root (all projects)
for d in netscope dnsentinel fwguard sentinel; do (cd "\" && python -m pytest -q); done
`

Python 3.11+ recommended. Each project is stdlib/dependency-light; see each project's own README for details.

## Notes
- This repo consolidates the original standalone repos for easier discovery. Original repos remain available.
- Dausos Observatory is intentionally kept separate as its own flagship project.
