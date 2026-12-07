# diamemu

Tests a Diameter mediation application by emulating both of its neighbours: the operator network that sends Gy/Ro credit-control requests, and the OCS that answers them. Traffic is taken from real pcap captures.

```
 operator emulator          mediation app            OCS emulator
 (diamemu replay)   ──CCR──▶  (under test)  ──CCR──▶  (diamemu ocs)
                   ◀──CCA──                 ◀──CCA──
```

| Stage | Command | Status |
|---|---|---|
| 1. Decode pcap → JSON, checked against the Wireshark dictionary | `diamemu decode` | done |
| 2. Replay operator requests to the mediation app | `diamemu replay`, `diamemu probe` | done |
| 3. OCS emulator: receive, validate and answer | `diamemu ocs` | done |

Pure Python 3.11+ with no runtime dependencies. Supports Gy/Ro (Auth-Application-Id 4); the engine is dictionary-driven, so other applications only need dictionary entries.

## Setup

```bash
uv sync            # creates .venv with diamemu and the dev tools (pytest, ruff, ty, PyYAML)
uv run diamemu --help
```

Without uv: `python3 -m venv .venv && .venv/bin/pip install -e '.[test,yaml]'`.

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

### Split per subscriber

```bash
diamemu split out/20251201_trace_VOICE_VOO/messages.jsonl out/20251201_trace_VOICE_VOO_2/messages.jsonl
diamemu split "pcap samples/20251201_trace_VOICE_VOO.pcap" --msisdn 32471679969    # straight from a pcap
```

The splitter groups every message by Session-Id and assigns each session to its subscriber: the Subscription-Id-Data of its requests, preferring the E.164 MSISDN. It writes `out/subscribers/<msisdn>/`. The two files there are seen from the mediation app's side:

| File | Content |
|---|---|
| `input.jsonl` | messages sent **to** the mediation app: the operator's CCRs and the OCS's CCAs |
| `output.jsonl` | messages the mediation app **sent**: its CCRs to the OCS and its CCAs to the operator, i.e. the expected results |

- **Input or output:** messages whose Origin-Realm is the mediation app's go to output. The default realm is `ipbb.prod.be`; change it with `--mediation-realm`.
- **Copies:** each message is kept once, even when it was captured at several tap points or on both sides of a relay. Copies are recognised by End-to-End identifier, because relays rewrite Hop-by-Hop.
- **Capture name:** each message gets `meta.capture`, the name of the capture it came from.
- **Index:** `out/subscribers/index.json` lists every subscriber's sessions with their request types and whether they were terminated.
- **Selection:** `--msisdn` (repeatable) writes only the subscribers you name.

To replay a single subscriber:

```bash
diamemu replay -c configs/mediation_lab.json --input out/subscribers/32471679969/input.jsonl \
    --msisdn 32471679969=32492003005 --asap -o results/sub_32471679969
```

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

## 3. OCS emulator

```bash
diamemu ocs -c configs/ocs_lab.json -o results/ocs_lab
diamemu ocs --listen 0.0.0.0:3868 --connect 16.0.0.30:3878 --origin-host dtr1.comverse.com --origin-realm comverse.com
```

The emulator stands in for the OCS:

- **Connections:**
  - It listens for the mediation app's connections and also connects out to each `connect` target. It reconnects every `reconnect_interval` seconds if a connection drops.
  - CER/CEA, DWR/DWA and DPR/DPA are handled automatically. CCRs are answered the same way on both kinds of connection.
- **Answers:**
  - Each CCA is built from a template for the request's CC-Request-Type, in `configs/ocs_templates/voo.json`. The templates come from real OCS answers in the VOICE_VOO captures, so the answers have the same AVPs in the same order with the same flags. For example, INITIAL is granted 1 s, UPDATE 300 s, and TERMINATE carries no MSCC.
  - Placeholders in the templates (`$session_id`, `$origin_host`, `$origin_realm`, `$cc_request_type`, `$cc_request_number`, `$result_code`, `$now`) are filled for each request.
  - A request type with no template gets 5012. Commands other than CCR get 3001 with the E bit set.
- **Live template changes:**
  - Before each CCR the emulator checks whether the template file has changed and reloads it, so you can change answers without a restart. The console prints `templates reloaded`.
  - Each template is encoded once while loading. If the file has a JSON error or an AVP that's unknown or invalid, the change is rejected with a `templates NOT reloaded` message and the previous templates stay in use. A broken file at startup stops the emulator.
- **Logging:** every received and sent message is written to `messages.jsonl` in the JSON format above, together with the dictionary findings for each request. Each CCR also prints one console line. Ctrl-C prints statistics.

| Key | Default | Meaning |
|---|---|---|
| `listen_host`, `listen_port` | `0.0.0.0`, `3870` | where to accept connections |
| `connect` | `[]` | `host:port` peers to connect to |
| `connect_local_port` | `0` (any) | fixed source port for outgoing connections |
| `reconnect_interval` | `10.0` | seconds between connection attempts |
| `origin_host`, `origin_realm` | `prod1.voice.voo.effortel.com`, `voice.prod.voo.effortel.com` | our identity in CER/CEA and in CCAs |
| `host_ip`, `product_name`, `vendor_id` | `auto`, `diamemu-ocs`, `0` | CER/CEA values |
| `templates` | `configs/ocs_templates/voo.json` | CCA templates |
| `reload_templates` | `true` | re-read the template file whenever it changes |
| `result_code` | `2001` | fills `$result_code` |
| `event_timestamp_offset` | `0` | seconds added to `$now` (the real OCS sends local time: use `3600`) |

`configs/ocs_lab.json` is the lab setup: identity `dtr1.comverse.com` / `comverse.com`, listening on 3868 and connecting to the mediation app at 16.0.0.30:3878. Before you send traffic, check that the app reports the peer as OPEN.

### Templates from recorded answers

```bash
diamemu template out/subscribers/32455123954 -o configs/ocs_templates/sub_32455123954.json
diamemu template out/20251201_trace_VOICE_VOO_2/messages.jsonl --msisdn 32496255679 -o configs/ocs_templates/x.json
```

`diamemu template` builds a template file from real OCS answers, so the emulator answers the way the real OCS answered that traffic.

- **Inputs:**
  - a subscriber directory from `split` (both its files are read);
  - one or more `messages.jsonl` files from `decode`, optionally narrowed to some subscribers with `--msisdn`.
- **Choosing the answer:** for each CC-Request-Type, one recorded OCS answer becomes the template. An OCS answer is a CCA whose Origin-Realm isn't the mediation app's. A 2001 answer is preferred; otherwise the first answer of that type is used.
- **Placeholders:**
  - These AVPs become placeholders: Session-Id, Origin-Host, Origin-Realm, CC-Request-Type and CC-Request-Number.
  - A top-level Result-Code of 2001 becomes `$result_code`, so `--result-code` still applies. Any other code, such as 4012, is kept as recorded.
  - Event-Timestamp becomes `$now` when it was a live time. Fixed values, such as the real OCS's 1999 date on TERMINATE, are kept.
  - Values inside grouped AVPs, such as MSCC, are always kept as recorded.
- **Missing request types:** types with no recorded answer are copied from `--base` (default `configs/ocs_templates/voo.json`). Use `--no-base` to write only the recorded types. Each template's `source` records where it came from.
- **Validation:** the file is test-encoded the same way the emulator loads it, and is only written if that succeeds.

Generating from the VOICE_VOO_2 capture reproduces the shipped `voo.json` exactly.

To use a generated file, set `"templates"` in the OCS config to it. If the emulator is already running, you can instead copy the generated file over its current template file; it reloads on the next CCR.

A full lab run uses two terminals:

```bash
diamemu ocs -c configs/ocs_lab.json -o results/ocs_lab                       # terminal 1
diamemu replay -c configs/mediation_lab.json --limit-sessions 1 --asap \
    --msisdn 32471679969=32492003005 -o results/run1                         # terminal 2
```

## Dictionaries

`dictionaries/wireshark/` holds the Wireshark Diameter XML dictionaries. `dictionary.xml` and `dictionary.dtd` are local versions with custom operator AVPs; keep them when refreshing the other files from upstream Wireshark. Use another dictionary with `--dictionary path/to/dictionary.xml` or the `DIAMEMU_DICT_DIR` environment variable.

## Tests

```bash
uv run pytest                     # everything
uv run pytest -m "not tshark"     # skip the tshark comparison
uv run ruff check && uv run ruff format --check   # lint and formatting
uv run ty check                   # type checking
```

- **Codec, dictionary and JSON:** unit tests for the codec, the dictionary loader and the JSON round-trip.
- **TCP reassembly:** tests built from crafted segments.
- **Replay and OCS emulator:** run against in-process peers. The OCS tests check the answer layout for each request type, logging, the error answers and the outgoing connection with reconnect.
- **Sample captures:** exact counts are checked for the captures in `pcap samples/`. These tests are skipped when the files are absent; the captures aren't in git because they contain subscriber data.
- **tshark comparison:** every decoded message is compared with tshark, AVP by AVP: values, flags, enums and bytes. These tests are skipped when tshark isn't installed.
