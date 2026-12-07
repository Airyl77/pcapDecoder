import pytest

from diamemu.codec import (
    AVP_MANDATORY,
    FLAG_REQUEST,
    Avp,
    Message,
    decode_value,
    encode_message,
    encode_value,
    parse_message,
)
from diamemu.dictionary import Dictionary
from diamemu.jsonio import dict_to_message, message_to_dict


@pytest.fixture(scope="module")
def dictionary():
    return Dictionary.load()


@pytest.mark.parametrize(
    "kind,value,wire",
    [
        ("int32", -2, b"\xff\xff\xff\xfe"),
        ("int64", -1, b"\xff" * 8),
        ("uint32", 4000000000, b"\xee\x6b\x28\x00"),
        ("uint64", 1, b"\0" * 7 + b"\x01"),
        ("float32", 1.5, b"\x3f\xc0\x00\x00"),
        ("float64", 1.5, b"\x3f\xf8" + b"\0" * 6),
        ("enum", 3, b"\0\0\0\x03"),
        ("utf8", "héllo", "héllo".encode()),
        ("octets", "00ff", b"\x00\xff"),
        ("time", "1970-01-01T00:00:00Z", (2208988800).to_bytes(4, "big")),
        ("address", "10.0.0.1", b"\0\x01\x0a\0\0\x01"),
        ("address", "::1", b"\0\x02" + b"\0" * 15 + b"\x01"),
        ("ip", "10.0.0.1", b"\x0a\0\0\x01"),
    ],
)
def test_value_roundtrip(kind, value, wire):
    assert encode_value(kind, value) == wire
    assert decode_value(kind, wire) == value


@pytest.mark.parametrize("kind,wire", [("uint32", b"\0"), ("time", b"\0"), ("ip", b"\0" * 5)])
def test_value_rejects_wrong_length(kind, wire):
    with pytest.raises(ValueError):
        decode_value(kind, wire)


def test_dictionary_resolves_gy_avps(dictionary):
    assert dictionary.missing_files == []
    assert dictionary.command_name(272, 4) == "Credit-Control"
    assert dictionary.avp(416).name == "CC-Request-Type"
    assert dictionary.avp(416).enums[1] == "INITIAL_REQUEST"
    assert dictionary.avp(456).kind == "grouped"
    assert dictionary.avp(873, 10415).name == "Service-Information"
    assert dictionary.avp(873) is None  # the vendor is part of the key


def ccr(extra=()):
    return Message(
        command_code=272,
        application_id=4,
        flags=FLAG_REQUEST,
        hop_by_hop=1,
        end_to_end=2,
        avps=[
            Avp(263, AVP_MANDATORY, data=b"sess;1"),  # needs padding
            Avp(416, AVP_MANDATORY, data=b"\0\0\0\x01"),
            Avp(456, AVP_MANDATORY, children=[Avp(432, AVP_MANDATORY, data=b"\0\0\0\x07")]),
            *extra,
        ],
    )


def test_message_roundtrip_through_json(dictionary):
    wire = encode_message(ccr())
    assert len(wire) % 4 == 0
    doc = message_to_dict(parse_message(wire, dictionary.is_grouped), dictionary)
    assert doc["header"]["command_name"] == "Credit-Control-Request"
    by_name = {a["name"]: a for a in doc["avps"]}
    assert by_name["CC-Request-Type"]["enum_name"] == "INITIAL_REQUEST"
    assert by_name["Multiple-Services-Credit-Control"]["children"][0]["value"] == 7
    assert encode_message(dict_to_message(doc, dictionary)) == wire


def findings(dictionary, avp):
    wire = encode_message(ccr([avp]))
    doc = message_to_dict(parse_message(wire, dictionary.is_grouped), dictionary)
    assert encode_message(dict_to_message(doc, dictionary)) == wire
    return {f["kind"] for f in doc.get("findings", ())}


def test_unknown_avp_is_reported_and_preserved(dictionary):
    assert findings(dictionary, Avp(999999, 0, vendor_id=1, data=b"\x01\x02")) == {"unknown_avp"}


def test_bad_enum_is_reported(dictionary):
    assert findings(dictionary, Avp(427, AVP_MANDATORY, data=b"\0\0\0\x63")) == {"bad_enum"}


def test_missing_mandatory_bit_is_reported(dictionary):
    assert findings(dictionary, Avp(427, 0, data=b"\0\0\0\x01")) == {"flag_mismatch"}


def test_wrong_size_value_falls_back_to_raw(dictionary):
    assert findings(dictionary, Avp(427, AVP_MANDATORY, data=b"\x01")) == {"raw_fallback"}


def test_family_prefixed_ipaddress_is_typed(dictionary):
    defn = dictionary.avp_by_name("GGSN-Address")
    assert defn.type_name == "IPAddress"
    avp = Avp(defn.code, AVP_MANDATORY, vendor_id=defn.vendor_id, data=b"\0\x01\x0a\0\0\x01")
    wire = encode_message(ccr([avp]))
    doc = message_to_dict(parse_message(wire, dictionary.is_grouped), dictionary)
    out = doc["avps"][-1]
    assert out["value"] == "10.0.0.1" and "encoding" not in out
    assert encode_message(dict_to_message(doc, dictionary)) == wire


def test_bare_ipaddress_keeps_its_captured_form(dictionary):
    defn = dictionary.avp_by_name("Framed-IP-Address")
    wire = encode_message(ccr([Avp(defn.code, AVP_MANDATORY, data=b"\x0a\0\0\x01")]))
    doc = message_to_dict(parse_message(wire, dictionary.is_grouped), dictionary)
    out = doc["avps"][-1]
    assert out["value"] == "10.0.0.1" and out["encoding"] == "ip"
    assert encode_message(dict_to_message(doc, dictionary)) == wire


def test_new_ipaddress_value_is_written_with_address_family(dictionary):
    # Regression: Host-IP-Address went out as 4 bare bytes and the peer rejected
    # the CER with 5012 "Only the IPv4 and IPv6 address families are supported".
    doc = {
        "header": {"flags": {"request": True}, "command_code": 257, "application_id": 0},
        "avps": [
            {"name": "Host-IP-Address", "value": "192.168.8.178"},
            {"name": "Host-IP-Address", "value": "2001:db8::1"},
        ],
    }
    v4, v6 = dict_to_message(doc, dictionary).avps
    assert v4.data == b"\0\x01" + bytes([192, 168, 8, 178])
    assert v6.data[:2] == b"\0\x02" and len(v6.data) == 18


def test_avp_can_be_authored_by_name(dictionary):
    doc = {
        "header": {
            "flags": {"request": True},
            "command_code": 272,
            "application_id": 4,
        },
        "avps": [
            {"name": "CC-Request-Type", "value": "TERMINATION_REQUEST"},
            {"name": "Service-Information", "children": []},
        ],
    }
    msg = dict_to_message(doc, dictionary)
    assert msg.avps[0].data == b"\0\0\0\x03" and msg.avps[0].flags & AVP_MANDATORY
    assert msg.avps[1].vendor_id == 10415
