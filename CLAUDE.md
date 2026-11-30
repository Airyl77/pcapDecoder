# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Purpose

`diamemu` tests an external Diameter **mediation application** by emulating both of its neighbours, in three stages:
1. **decode**: Diameter in pcap → JSON, with every AVP checked against the Wireshark dictionary (done).
2. **replay**: the operator side, a client that sends the decoded operator CCRs to the mediation app (done).
3. **OCS emulator**: a server that receives CCRs from the mediation app, validates them and answers (not built yet; reuse `peer.serve`).

The scope is Gy/Ro credit control (application 4, CCR/CCA 272) on a generic engine driven by the dictionary. The code uses only the standard library; pytest and PyYAML are optional.

## Commands

```bash
.venv/bin/python -m pytest                          # full suite
.venv/bin/python -m pytest tests/test_replay.py -k msisdn   # single test
.venv/bin/python -m pytest -m "not tshark"          # skip tshark comparison (slow)

# CLI (no install needed with PYTHONPATH)
PYTHONPATH=src .venv/bin/python -m diamemu.cli decode "pcap samples/X.pcap" -o out [--port 3869 --port 3875]
PYTHONPATH=src .venv/bin/python -m diamemu.cli replay -c configs/mediation_lab.json --dry-run
PYTHONPATH=src .venv/bin/python -m diamemu.cli replay -c configs/mediation_lab.json --limit-requests 1 --asap --msisdn OLD=NEW -o results/run
PYTHONPATH=src .venv/bin/python -m diamemu.cli probe -c configs/mediation_lab.json   # CER/DWR/DPR only, no traffic
```

Tests that need `pcap samples/*.pcap` (not tracked in git) or `tshark` skip themselves when those are missing. `test_samples.py` pins exact message, duplicate and pair counts per capture. If reassembly changes those counts, check the result against tshark before you update them.

## Architecture

Everything works from one dictionary and one codec: the same code decodes pcaps, encodes the messages that are sent, and validates the messages that are received.

- `dictionary/`: loads Wireshark XML. `dictionary.xml` pulls in the other files through DTD external entities, which the loader expands as text, including `dictionary.ent` and the `&Custom;` entity. `typedefn` inheritance maps each type to a codec *kind* (`_KIND_BY_TYPE`).
- `codec/`: `wire.py` handles the header and AVP binary format (`Message`, `Avp`, `parse_message`, `encode_message`). `types.py` converts a value to and from bytes for a given kind.
- `verify.py`: produces the dictionary findings `unknown_avp`, `flag_mismatch`, `malformed`, `bad_enum` and `unexpected_child`. These are recorded, not used to reject messages.
- `jsonio/`: converts between `Message` and JSON, and must always round-trip **byte-exact**:
  - when a value would not re-encode to its original bytes, the AVP gets `raw_hex`, which takes precedence;
  - when a type has two wire forms (OctetStringOrUTF8; IPAddress as bare 4/16 bytes or as Address with a family prefix), the non-default form is recorded in `encoding`;
  - new IPAddress values default to the family-prefixed form, because the mediation app rejects bare ones with 5012;
  - AVPs can be written by `name` without a `code`, and enum values by name.
- `pcap/`: a pure-Python pcap/pcapng reader, then `net.py` (link, IP and TCP/SCTP layers), then `streams.py`, then `extract.py`.
  - The captures are **filtered per subscriber and merged from several tap points**. That produces sequence holes, duplicates, sequence numbers that go backwards and NAT copies. So `TcpStream` reassembles segment by segment, not in order: it deduplicates on (seq, len) and on a message hash, and salvages messages starting at any valid header. Packets are sorted by timestamp before reassembly.
  - Don't replace this with in-order reassembly; that lost about 65% of the messages.
  - Flows are detected by a valid header, not only by port.
- `decode.py`: for each pcap it writes `out/<stem>/messages.jsonl`, `index.json` (request/answer pairs, matched after the fact so order doesn't matter) and `report.json`.
- `peer.py`: an asyncio Diameter peer.
  - Handles CER/CEA, DWR/DWA and DPR/DPA automatically and correlates answers by hop-by-hop identifier.
  - `connect()` binds the socket first, with SO_REUSEADDR, because the mediation app only accepts source port 3869.
  - `serve()` is the server side.
- `messages.py`: helpers to build and inspect messages (`avp`, `build`, `value`, `result_code`, which also reads Experimental-Result).
- `client/replay.py`, the stage 2 replay:
  - `select_sessions` keeps operator requests (Origin-Host globs), drops capture copies and groups the requests by Session-Id.
  - `rewrite` sets a new Session-Id, Origin-Host/Realm, Destination-Host, Event-Timestamp and the `msisdn_map` substitutions. MSISDNs are replaced in text AVPs only.
  - `replay` runs the sessions concurrently and sends each session's requests in order. After a failure, the rest of that session is skipped.
  - Each run writes `results.jsonl`, `answers.jsonl` and `summary.json`.
  - `load_config` rejects unknown config keys.

## Domain rules that are easy to get wrong

- **Destination-Host:** the operator side is a cluster. The first request of a session is routed by realm only (no Destination-Host). Every later request uses the Origin-Host of the node that answered (`destination_host: "learn"`). The capture confirms this.
- **Operator leg:** requests from `*.rhino.osg`, realm `osg.orange.be`, to realm `ipbb.prod.be`. Work only on the `20251201_trace_VOICE_VOO*` captures; ignore ConnectXData.
- **`dictionaries/wireshark/dictionary.xml` and `dictionary.dtd`** are the user's own files and contain custom operator AVPs. Never overwrite them. The other XML files are vendored from upstream Wireshark.
- **tshark as the test oracle** (`tests/tshark_pdml.py`):
  - TCP analysis and desegmentation must be disabled.
  - Ports 3869 and 3875 need decode-as for both TCP and SCTP.
  - Custom AVPs only resolve when `WIRESHARK_DATA_DIR` points at a temporary directory whose `diameter` symlink leads to `dictionaries/wireshark`.
  - Set `TZ=UTC`.

## Lab

- **Mediation app:** `16.0.0.30:3875`. From WSL the local source address is 16.0.0.1 on `eth4`. The app accepts `*.rhino.osg` peers from source port 3869 only. See `configs/mediation_lab.json`.
- **Expected results while no OCS emulator is running:** 3002 `DIAMETER_UNABLE_TO_DELIVER`. MSISDN 32471679969 hits a filtering rule (5030), so map it to 32466013468.
- **Traffic is outward-facing:** run `probe` or `--dry-run` first, and send real traffic only when the user asks for it.
- **Outputs:** `out/` holds decoded captures (git-ignored) and `results/` holds replay runs.
