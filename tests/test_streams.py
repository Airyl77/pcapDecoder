from diamemu.pcap.net import PROTO_TCP, parse_packet
from diamemu.pcap.reader import Packet
from diamemu.pcap.streams import TcpStream, salvage


def msg(size=40, tag=0):
    body = bytes([tag]) * (size - 20)
    return b"\x01" + size.to_bytes(3, "big") + b"\x80" + b"\0" * 15 + body


def test_holes_in_sequence_space_do_not_delay_messages():
    s = TcpStream(True)
    assert s.add(1000, msg(tag=1)) == [msg(tag=1)]
    assert s.add(9000, msg(tag=2)) == [msg(tag=2)]


def test_backwards_sequence_is_not_mistaken_for_a_retransmission():
    # Regression: these were dropped, losing two thirds of a merged trace.
    s = TcpStream(True)
    assert s.add(9000, msg(tag=1)) == [msg(tag=1)]
    assert s.add(1000, msg(tag=2)) == [msg(tag=2)]
    assert s.duplicates == 0


def test_duplicate_from_second_tap_is_dropped():
    s = TcpStream(True)
    assert s.add(1000, msg()) == [msg()]
    assert s.add(1000, msg()) == []
    assert s.duplicates == 1


def test_retransmission_cut_differently_is_dropped():
    s = TcpStream(True)
    assert s.add(1000, msg(tag=1)) == [msg(tag=1)]
    assert s.add(1000, msg(tag=1) + msg(tag=2)) == [msg(tag=2)]
    assert s.duplicates == 1


def test_several_messages_in_one_segment():
    s = TcpStream(True)
    assert s.add(0, msg(tag=1) + msg(60, tag=2)) == [msg(tag=1), msg(60, tag=2)]


def test_message_spanning_segments():
    s = TcpStream(True)
    m = msg(100)
    assert s.add(0, m[:30]) == []
    assert s.add(30, m[30:70]) == []
    assert s.add(70, m[70:]) == [m]
    assert s.incomplete_messages == 0


def test_spanning_message_with_segments_out_of_order():
    s = TcpStream(True)
    m = msg(100)
    assert s.add(50, m[50:]) == []
    assert s.add(0, m[:50]) == [m]


def test_segment_ending_mid_message_then_next_message():
    s = TcpStream(True)
    a, b = msg(tag=1), msg(tag=2)
    assert s.add(0, a + b[:25]) == [a]
    assert s.add(65, b[25:]) == [b]


def test_lost_continuation_is_reported_not_emitted():
    s = TcpStream(True)
    assert s.add(0, msg(100)[:50]) == []
    assert s.add(5000, msg(tag=2)) == [msg(tag=2)]
    assert s.incomplete_messages == 1
    assert s.unused_bytes == 50


def test_capture_starting_mid_message_recovers_next_message():
    s = TcpStream(True)
    assert s.add(0, b"\xaa" * 13 + msg(tag=1)) == [msg(tag=1)]
    assert s.salvaged == 1 and s.discarded == 13


def test_salvage_requires_candidate_to_line_up():
    fake = b"\x01\x00\x00\x28\x00" + b"\0" * 15  # claims 40 bytes, only 20 + junk follow
    assert salvage(fake + b"\xff" * 10)[0] == []


def test_untrusted_flow_ignores_other_protocols():
    s = TcpStream(False)
    assert s.add(0, b"GET / HTTP/1.1\r\n\r\n" + b"x" * 50) == []
    assert not s.proven and s.unused_bytes == 0


def test_untrusted_flow_is_detected_from_a_whole_message():
    s = TcpStream(False)
    assert s.add(0, msg()) == [msg()]
    assert s.proven


def tcp_packet(ident=0x1234, flags_frag=0x4000, trailer=b""):
    payload = msg()
    tcp = (1234).to_bytes(2, "big") + (3868).to_bytes(2, "big")
    tcp += (7).to_bytes(4, "big") + b"\0" * 4 + b"\x50\x18" + b"\0" * 6
    total = 20 + len(tcp) + len(payload)
    ip = b"\x45\0" + total.to_bytes(2, "big") + ident.to_bytes(2, "big")
    ip += flags_frag.to_bytes(2, "big") + b"\x40\x06\0\0" + bytes([10, 0, 0, 1, 10, 0, 0, 2])
    eth = b"\0" * 12 + b"\x08\x00"
    return Packet(1, 0.0, 1, eth + ip + tcp + payload + trailer)


def test_ip_identification_is_not_read_as_fragment_field():
    # Regression: a non-zero IP ID made nearly every packet look like a fragment.
    seg = parse_packet(tcp_packet(ident=0xFFFF))
    assert seg is not None
    assert seg.proto == PROTO_TCP and seg.seq == 7 and seg.payload == msg()


def test_ethernet_padding_is_trimmed():
    seg = parse_packet(tcp_packet(trailer=b"\0" * 6))
    assert seg is not None and seg.payload == msg()
