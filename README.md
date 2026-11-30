# diamemu

Tests a Diameter mediation application by emulating both of its neighbours: the operator network that sends Gy/Ro credit-control requests, and the OCS that answers them. Traffic is taken from real pcap captures.

```
 operator emulator          mediation app            OCS emulator
 (diamemu replay)   ──CCR──▶  (under test)  ──CCR──▶  (stage 3, planned)
                   ◀──CCA──                 ◀──CCA──
```

| Stage | Command | Status |
|---|---|---|
| 1. Decode pcap → JSON, checked against the Wireshark dictionary | `diamemu decode` | done |
| 2. Replay operator requests to the mediation app | `diamemu replay`, `diamemu probe` | done |
| 3. OCS emulator: receive, validate and answer | — | planned |

Pure Python 3.11+ with no runtime dependencies. Supports Gy/Ro (Auth-Application-Id 4); the engine is dictionary-driven, so other applications only need dictionary entries.

## Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'      # add ,yaml for YAML configs
```

Without installing, run it as `PYTHONPATH=src python -m diamemu.cli ...`.

Optional: install `tshark` (Wireshark 4.x) to run the decoder comparison tests.

## 1. Decode captures

```bash
diamemu decode "pcap samples/20251201_trace_VOICE_VOO.pcap" -o out --port 3869 --port 3875
```

- Reads pcap and pcapng files: Ethernet, Linux cooked capture (SLL/SLL2), raw IP or null loopback; VLAN tags; IPv4/IPv6; TCP and SCTP.
- Port 3868 is always treated as Diameter. Add others with `--port`. Diameter flows on other ports are found by their headers.
- TCP is reassembled segment by segment, which handles captures that are filtered per subscriber or merged from several tap points:
  - sequence holes
  - duplicates
  - out-of-order timestamps
  - NAT copies of the same message

Output goes to `out/<capture name>/`:

| File | Content |
|---|---|
| `messages.jsonl` | one JSON document per Diameter message (`--split` also writes one file each) |
| `index.json` | request/answer pairs, unanswered requests and unmatched answers |
| `report.json` | per-command counts, dictionary findings, unknown AVPs, transport statistics |

### JSON format

```json
{
  "meta":   {"seq": 1, "frame": 5256, "ts": 1764591053.18, "time": "2025-12-01T12:10:53.180360+00:00",
             "transport": "tcp", "src": "10.0.0.1:32886", "dst": "10.0.0.2:3875",
             "flow": "tcp 10.0.0.1:32886->10.0.0.2:3875", "connection": "tcp 10.0.0.1:32886 10.0.0.2:3875"},
  "header": {"command_code": 272, "command_name": "Credit-Control-Request", "application_id": 4,
             "flags": {"request": true, "proxiable": true, "error": false, "retransmitted": false},
             "hop_by_hop": 123, "end_to_end": 456},
  "avps": [
    {"code": 263, "name": "Session-Id", "flags": {"M": true, "P": false}, "type": "UTF8String", "value": "..."},
    {"code": 416, "name": "CC-Request-Type", "type": "Enumerated", "value": 1, "enum_name": "INITIAL_REQUEST"}
  ]
}
```

- **Byte-exact round trip:** every document re-encodes to exactly the bytes that were captured. If a value can't reproduce its original bytes, the AVP carries `raw_hex`, which takes precedence over `value`. To make an edited `value` take effect, delete `raw_hex`.
- **Wire form:** for types that have two wire forms, `encoding` records the form the capture used.
- **Hand-written documents:** an AVP can be given by `name` alone, without `code`, and enum values can be given by name.
- **Dictionary findings:** problems found against the dictionary are listed under `findings`. They are reported but don't block decoding. The finding kinds are:
  - `unknown_avp`
  - `flag_mismatch`
  - `bad_enum`
  - `malformed`
  - `unexpected_child`

## 2. Replay operator traffic

```bash
diamemu probe  -c configs/mediation_lab.json                 # CER/CEA, DWR/DWA, DPR only
diamemu replay -c configs/mediation_lab.json --dry-run       # show what would be sent
diamemu replay -c configs/mediation_lab.json --limit-requests 1 --asap -o results/run1
```

How the replay works:

1. **Selection:** it takes requests whose Origin-Host matches `origin_hosts`, drops capture copies, and groups them into sessions by Session-Id. Sessions without an INITIAL request are skipped.
2. **Connection:** it opens a connection and runs CER/CEA, keeps it alive with DWR, and closes it with DPR. Lost connections are reconnected with backoff.
3. **Sending:** each session's requests are sent in their original order, with the next one waiting for the previous answer. Sessions run concurrently. After a failure or timeout, the rest of that session is skipped.
4. **Rewriting:** each request is rewritten before it is sent:
   - a new Session-Id;
   - Origin-Host and Origin-Realm;
   - Destination-Host;
   - Event-Timestamp;
   - MSISDN substitutions, applied to text AVPs only.

Destination-Host defaults to `learn`: the first request of a session is routed by realm only, and later requests go to the host that answered. This is how the clustered operator nodes behave in the captures.

Command-line options override the config: `--target host:port`, `--input`, `--speed`, `--rate`, `--asap`, `--limit-sessions`, `--limit-requests`, `--max-sessions`, `--timeout`, `--msisdn OLD=NEW` (repeatable).

Each run writes `results.jsonl` (one line per request: result code, latency, error), `answers.jsonl` (received answers in the JSON format above) and `summary.json`. The exit code is 1 if any request failed.

### Config keys (JSON, or YAML with PyYAML)

| Key | Default | Meaning |
|---|---|---|
| `target_host`, `target_port` | `127.0.0.1`, `3868` | system under test |
| `local_host`, `local_port` | any | fixed source address/port (a fixed port allows only one identity) |
| `inputs` | — | `messages.jsonl` files from `decode` |
| `origin_hosts` | `["*"]` | glob patterns selecting the operator side |
| `destination_realm` | any | also require this Destination-Realm |
| `command_code` | `272` | command to replay |
| `require_initial` | `true` | skip sessions whose INITIAL wasn't captured |
| `limit_sessions`, `limit_requests` | `0` (all) | cut the run short |
| `origin_host` | `keep` | our identity; `keep` opens one connection per original Origin-Host |
| `origin_realm` | original | |
| `host_ip` | `auto` | Host-IP-Address in CER; `auto` = local socket address |
| `product_name` | `diamemu` | |
| `destination_host` | `learn` | `learn`, `keep`, `drop`, or a fixed host |
| `event_timestamp` | `now` | `now` or `keep` |
| `msisdn_map` | `{}` | `{"old": "new"}` replacements in text AVPs |
| `pacing` | `original` | `original` (scaled by `speed`), `rate` (requests/s), `asap` |
| `speed`, `rate` | `1.0`, `10.0` | |
| `max_sessions` | `0` (unlimited) | concurrent sessions |
| `timeout` | `5.0` | seconds per answer |
| `success_codes` | `[2001]` | result codes counted as success |
| `connect_retries` | `3` | |

Unknown keys are rejected. Two configs are included:

- `configs/operator_voice_voo.json` replays to a local peer.
- `configs/mediation_lab.json` targets the lab mediation app at 16.0.0.30:3875. It connects from source port 3869 as `mul-rhino1-prod.rhino.osg`.

## Dictionaries

`dictionaries/wireshark/` holds the Wireshark Diameter XML dictionaries. `dictionary.xml` and `dictionary.dtd` are local versions with custom operator AVPs; keep them when refreshing the other files from upstream Wireshark. Use another dictionary with `--dictionary path/to/dictionary.xml` or the `DIAMEMU_DICT_DIR` environment variable.

## Tests

```bash
.venv/bin/python -m pytest                     # everything
.venv/bin/python -m pytest -m "not tshark"     # skip the tshark comparison
```

- **Codec, dictionary and JSON:** unit tests for the codec, the dictionary loader and the JSON round-trip.
- **TCP reassembly:** tests built from crafted segments.
- **Replay:** run against an in-process fake OCS.
- **Sample captures:** exact counts are checked for the captures in `pcap samples/`. These tests are skipped when the files are absent; the captures aren't in git because they contain subscriber data.
- **tshark comparison:** every decoded message is compared with tshark, AVP by AVP: values, flags, enums and bytes. These tests are skipped when tshark isn't installed.
