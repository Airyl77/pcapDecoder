# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Purpose

`diamemu` tests an external Diameter **mediation application** by emulating both of its neighbours, in three stages:
1. **decode**: Diameter in pcap → JSON, with every AVP checked against the Wireshark dictionary (done).
2. **replay**: the operator side, a client that sends the decoded operator CCRs to the mediation app (done).
3. **ocs**: the OCS side, which receives CCRs from the mediation app, checks them against the dictionary and answers with CCAs built from real OCS answers in the traces (done).

The scope is Gy/Ro credit control (application 4, CCR/CCA 272) on a generic engine driven by the dictionary. The code uses only the standard library; pytest and PyYAML are optional.

## Commands

The project is managed with uv; dev tools (pytest, ruff, ty, PyYAML) are in the `dev` dependency group.

```bash
uv sync                                    # create/update .venv with dev tools
uv run ruff check --fix && uv run ruff format   # lint + format (config in pyproject.toml)
uv run ty check                            # type check src/ and tests/
uv run pytest                              # full suite
uv run pytest tests/test_replay.py -k msisdn    # single test
uv run pytest -m "not tshark"              # skip tshark comparison (slow)

uv run diamemu decode "pcap samples/X.pcap" -o out [--port 3869 --port 3875]
uv run diamemu split out/*VOICE_VOO*/messages.jsonl [--msisdn N]   # -> out/subscribers/<msisdn>/{input,output}.jsonl
uv run diamemu template out/subscribers/<msisdn> -o configs/ocs_templates/<name>.json   # OCS answers -> templates
uv run diamemu replay -c configs/mediation_lab.json --dry-run
uv run diamemu replay -c configs/mediation_lab.json --limit-requests 1 --asap --msisdn OLD=NEW -o results/run
uv run diamemu probe -c configs/mediation_lab.json   # CER/DWR/DPR only, no traffic
uv run diamemu ocs -c configs/ocs_lab.json -o results/ocs_lab   # OCS emulator: listens on :3868 and connects out to 16.0.0.30:3878
```

ruff, ty and pytest should all pass before a commit. ty is strict about `None`: use `Dictionary.require(name)` (raises if unknown) rather than `avp_by_name(name)` when the AVP must exist, and `el.attrib["x"]` for required XML attributes.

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
- `split.py`: splits decoded messages (or pcaps, decoded first) per subscriber.
  - Messages are grouped by Session-Id. The subscriber is the E.164 Subscription-Id-Data from the session's requests.
  - It writes `input.jsonl`, the messages sent to the mediation app, and `output.jsonl`, the messages the app sent. The split is by Origin-Realm `ipbb.prod.be`.
  - Copies are deduplicated on End-to-End, not Hop-by-Hop, because the OCS leg goes through a relay that rewrites Hop-by-Hop.
  - Mediation behaviour that the split shows up:
    - one operator CCR can cause several CCRs towards the OCS;
    - some requests are answered without contacting the OCS.
- `server/templates.py`: builds emulator template files from recorded OCS answers, meaning CCAs whose Origin-Realm isn't the mediation app's.
  - It keeps one answer per CC-Request-Type, preferring 2001.
  - Only top-level AVPs become placeholders. Result-Code becomes `$result_code` only when it is 2001. Event-Timestamp becomes `$now` only when it was within a day of capture time, so the fixed 1999 TERMINATE timestamp is kept.
  - Generating from VOICE_VOO_2 must reproduce `configs/ocs_templates/voo.json`. `tests/test_templates.py` checks this.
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
- `server/ocs.py`, the stage 3 OCS emulator:
  - Each CCA comes from a template in `configs/ocs_templates/voo.json`, one per CC-Request-Type. The templates were taken from real OCS answers (the first VOICE_VOO_2 answers with 2001), and re-encoding them reproduces about 99.7% of the captured answers byte for byte.
  - The templates use placeholders: `$session_id`, `$origin_host`, `$origin_realm`, `$cc_request_type`, `$cc_request_number`, `$result_code` and `$now`.
  - The template file is reloaded whenever its mtime changes (checked before each CCR). Every template is test-encoded on load, so a bad edit is rejected and the previous templates are kept. A bad file at startup raises an error.
  - A request type with no template gets 5012. Commands other than CCR get 3001 with the E bit set.
  - It listens on `listen_port`, and it also dials every `connect` target (`host:port`), reconnecting every `reconnect_interval`. CCRs are answered the same way on both kinds of connection.
  - Every rx and tx message is written to `<out>/messages.jsonl` in the stage 1 format, with the dictionary findings for each request.

## Domain rules that are easy to get wrong

- **Destination-Host:** the operator side is a cluster. The first request of a session is routed by realm only (no Destination-Host). Every later request uses the Origin-Host of the node that answered (`destination_host: "learn"`). The capture confirms this.
- **Operator leg:** requests from `*.rhino.osg`, realm `osg.orange.be`, to realm `ipbb.prod.be`. Work only on the `20251201_trace_VOICE_VOO*` captures; ignore ConnectXData.
- **Real OCS CCA layout**, which the templates follow:
  - INITIAL and UPDATE answers carry MSCC (with GSU CC-Time 1 on INITIAL and 300 on UPDATE), Credit-Control-Failure-Handling, Validity-Time and Prefered-Language (vendor 3902, M flag clear).
  - TERMINATE answers have no MSCC and use a fixed Event-Timestamp of `1999-11-30T08:00:00Z`.
  - The real OCS sends local time in Event-Timestamp, so the lab config sets `event_timestamp_offset: 3600`.
- **`dictionaries/wireshark/dictionary.xml` and `dictionary.dtd`** are the user's own files and contain custom operator AVPs. Never overwrite them. The other XML files are vendored from upstream Wireshark.
- **tshark as the test oracle** (`tests/tshark_pdml.py`):
  - TCP analysis and desegmentation must be disabled.
  - Ports 3869 and 3875 need decode-as for both TCP and SCTP.
  - Custom AVPs only resolve when `WIRESHARK_DATA_DIR` points at a temporary directory whose `diameter` symlink leads to `dictionaries/wireshark`.
  - Set `TZ=UTC`.

## Lab

- **Addresses:** WSL is 16.0.0.40 (on `eth6`) and the mediation app is 16.0.0.30.
- **Operator leg** (`configs/mediation_lab.json`): replay sends to `16.0.0.30:3875`. The app accepts `*.rhino.osg` peers from source port 3869 only.
- **OCS leg** (`configs/ocs_lab.json`): the emulator presents itself as `dtr1.comverse.com`, realm `comverse.com`. It connects out to the app at `16.0.0.30:3878`, and the app's CER and CEA come from `VOICE-OBE.drfbor1.ipbb.prod.be`.
  - The app routes CCRs over a set of comverse.com peers (dtr1, dtr2, drdtr10, drdtr20). A peer is used only once its `getDestinations()` state is OPEN.
  - Listening on 3868 alone wasn't enough: the app attached that inbound connection to a different peer entry.
- **MSISDN:** use 32492003005, because other numbers hit a filtering rule (5030). For example, `--msisdn 32471679969=32492003005`.
- **Expected results:** 2001 end to end. Without a connected OCS peer the result is 3002 `DIAMETER_UNABLE_TO_DELIVER`.
- **Sessions:** only 107 of the 946 replayable sessions end with a TERMINATE in the capture. To close a test session, write one of those to a file and replay it with `--input`. `results/session_iut.jsonl` (INITIAL, UPDATE, TERMINATE) is such a file, kept locally only because `results/` is git-ignored.
- **Known dictionary findings in CCRs from the app:**
  - `3GPP-Reporting-Reason` appears inside MSCC, where the dictionary doesn't list it;
  - `CS-Information/Call-Type` is sometimes 0, which isn't a defined value.
  These are warnings only.
- **Traffic is outward-facing:** run `probe` or `--dry-run` first, and send real traffic only when the user asks for it.
- **Outputs:** `out/` holds decoded captures (git-ignored) and `results/` holds replay runs.
