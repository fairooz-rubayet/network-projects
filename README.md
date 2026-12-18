# Sentinel

[![CI](https://github.com/fairooz-rubayet/sentinel-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/fairooz-rubayet/sentinel-log-analyzer/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Security log analysis for auth logs** — parses Linux syslog auth lines
(SSH failures/successes, sudo commands, user creation, `su`) and JSON log
lines into normalised events, then runs deterministic sliding-window
detectors for brute force, credential stuffing, success-after-failures,
rapid IP changes, and sensitive sudo commands. Text or JSON reports.

## Quick start

```bash
git clone https://github.com/fairooz-rubayet/sentinel-log-analyzer.git
cd sentinel-log-analyzer
pip install -e ".[test]"

sentinel analyze /var/log/auth.log                 # text report
sentinel analyze auth.log --year 2026 --json report.json
sentinel demo                                      # synthetic attack log
```

```python
from sentinel import parse_lines, build_report

events, malformed = parse_lines(open("auth.log"), year=2026)
report = build_report(events, malformed)
print(report["findings"])   # [{"type": "brute_force", "severity": "high", ...}]
```

## How it works

```mermaid
flowchart LR
    LOG[auth.log / JSON lines] --> PARSE[parsers.py<br/>normalise to Events]
    PARSE --> DET[detectors.py]
    DET --> BF[brute force<br/>N fails / user+IP / window]
    DET --> CS[credential stuffing<br/>distinct users / IP]
    DET --> SAF[success after failures]
    DET --> RIC[rapid IP change]
    DET --> SUDO[sensitive sudo commands]
    BF --> REP[text / JSON report]
    CS --> REP
    SAF --> REP
    RIC --> REP
    SUDO --> REP
```

Notes on assumptions (documented, not hidden):

- Syslog timestamps have no year/timezone: `--year` selects the year and
  times are interpreted as UTC. All detectors are relative-time based, so
  findings are unaffected as long as one file uses one convention.
- JSON logs: timestamps from `ts`/`timestamp`/`time`/`@timestamp`
  (epoch or ISO-8601); user/IP from common field aliases.
- Lines that parse as neither are counted as `malformed`, never silently
  dropped from the summary.

## Demo output

```text
$ sentinel demo
events: 14  malformed: 1
by type: login_success=2, ssh_failed=11, sudo_command=1
findings: 4
  [high] brute_force {'user': 'alice', 'src_ip': '203.0.113.9', 'count': 6, ...}
  [high] credential_stuffing {'src_ip': '198.51.100.7', 'distinct_users': ['bob', 'carol', 'dave', 'erin', 'frank'], ...}
  [medium] rapid_ip_change {'user': 'bob', 'from_ip': '192.0.2.5', 'to_ip': '192.0.2.99', ...}
  [medium] sudo_abuse {'user': 'alice', 'command': '/usr/bin/visudo', ...}
demo OK: attack patterns detected in synthetic log
```

## Package layout

```text
src/sentinel/
├── parsers.py    # auth syslog + JSON line normalisation to Events
├── detectors.py  # sliding-window attack-pattern detectors + report
└── cli.py        # sentinel analyze|demo
```

## Testing

```bash
pip install -e ".[test]"
pytest
```

**18 tests** cover: each auth-line pattern (failed/invalid/accepted SSH,
sudo, useradd, garbage), JSON field/timestamp aliases, malformed-line
counting, every detector positive and negative cases (threshold and
window edges), and the CLI demo/file analysis with JSON output.

## Limitations and future work

- Auth-log flavoured: web-server, firewall and application-specific log
  schemas need new parsers (the Event model is the extension point).
- Detectors are statistical tripwires, not attribution: shared NAT IPs
  and legitimate distributed logins can false-positive. Tune thresholds
  per environment (`--window`/`--threshold` are detector parameters in
  code; CLI exposes year only today — see detectors API).
- No live tailing/following mode, no GeoIP, no user-allowlisting.
- Year assumption for syslog timestamps must be set correctly for
  multi-year archives (relative windows still work within one file).

## License

[MIT](LICENSE)
