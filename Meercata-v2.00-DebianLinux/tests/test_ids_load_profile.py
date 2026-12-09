import hashlib
import ipaddress
import struct
from pathlib import Path

import pytest

from tools import ids_load_profile as profile

CORPUS = Path(__file__).parents[1] / "regression-packs/production-baseline-v1"


def valid_checksums(frame):
    size = struct.unpack_from("!H", frame, 16)[0]
    assert profile.checksum(frame[14:34]) == 0
    protocol = frame[23]
    if protocol == 1:
        assert profile.checksum(frame[34:14 + size]) == 0
    else:
        pseudo = frame[26:34] + struct.pack("!BBH", 0, protocol, size - 20)
        assert profile.checksum(pseudo + frame[34:14 + size]) == 0


def test_profile_is_reproducible_complete_and_preserves_packet_checksums(tmp_path):
    first = profile.build_profile(CORPUS, tmp_path / "one.pcap", 2)
    second = profile.build_profile(CORPUS, tmp_path / "two.pcap", 2)
    assert first["pcap_sha256"] == second["pcap_sha256"]
    frames = profile.read_frames(tmp_path / "one.pcap")
    assert len(frames) == first["packets"] == 2000
    assert sum(map(len, frames)) == first["l2_packet_bytes"]
    assert first["expected_primary_alerts"] == {str(sid): 2 for sid in profile.ORACLE_SIDS}
    assert sum(profile.CANARY_TEXT in frame for frame in frames) == 2
    assert len(first["source_pcap_sha256"]) == 7
    for frame in frames:
        valid_checksums(frame)
        assert any(ipaddress.IPv4Address(frame[26:30]) in ipaddress.IPv4Network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
        assert any(ipaddress.IPv4Address(frame[30:34]) in ipaddress.IPv4Network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def test_rewritten_tcp_conversation_keeps_matching_reverse_endpoints():
    corpus, _ = profile.load_corpus(CORPUS)
    frames = [profile.rewrite_frame(f, profile.client_address(300), 23456) for f in corpus["tcp-response-positive"]]
    assert frames[0][26:30] == frames[1][30:34] == profile.client_address(300)
    assert frames[0][30:34] == frames[1][26:30]
    assert struct.unpack_from("!H", frames[0], 34)[0] == struct.unpack_from("!H", frames[1], 36)[0] == 23456
    assert b"uid=0(root)" in frames[-1]
    completion = profile.finish_tcp(frames[-1])
    assert len(completion) == 4 and [frame[47] for frame in completion] == [0x10, 0x11, 0x11, 0x10]
    payload_sequence, _ = struct.unpack_from("!II", frames[-1], 38)
    assert struct.unpack_from("!I", completion[0], 42)[0] == payload_sequence + len(b"uid=0(root)\n")
    frames.extend(completion)
    for frame in frames:
        valid_checksums(frame)


@pytest.mark.parametrize("blocks", [0, 501, -1, True, 1.5])
def test_profile_bounds_are_enforced_before_creating_output(tmp_path, blocks):
    target = tmp_path / "profile.pcap"
    with pytest.raises(ValueError):
        profile.build_profile(CORPUS, target, blocks)
    assert not target.exists()


def test_warmup_marker_is_distinct_and_canary_pressure_exceeds_queue(tmp_path):
    warmup = profile.canary_frame(profile.client_address(0), 0, tag=b"MRCSTART8")
    assert profile.CANARY_TEXT not in warmup
    valid_checksums(warmup)
    metadata = profile.build_canary_burst(tmp_path / "burst.pcap")
    frames = profile.read_frames(tmp_path / "burst.pcap")
    assert len(frames) == 1200 and len(set(frames)) == 1200
    assert metadata["expected_primary_alerts"] == {str(profile.CANARY_SID): 1200}
    for frame in frames:
        valid_checksums(frame)


@pytest.mark.parametrize("index", [-1, 508, True])
def test_address_pool_cannot_escape_documentation_ranges(index):
    with pytest.raises(ValueError):
        profile.client_address(index)


def test_truncated_pcap_and_existing_output_are_refused(tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes((CORPUS / "dns-benign.pcap").read_bytes()[:-1])
    with pytest.raises(ValueError):
        profile.read_frames(path)
    path.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        profile.build_profile(CORPUS, path, 1)
    assert path.read_bytes() == b"existing"
