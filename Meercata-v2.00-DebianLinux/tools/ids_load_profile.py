"""Deterministic, benign-dominant load PCAPs from the reviewed local corpus."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import struct
from pathlib import Path

BLOCK_PACKETS = 1000
MAX_BLOCKS = 500
CANARY_SID = 9902801
CANARY_TEXT = b"MRCLOAD28"
CLIENT = ipaddress.IPv4Address("192.0.2.10").packed
CASES = ("dns-scan-positive", "http-exploit-positive", "tcp-response-positive",
         "udp-remote-positive", "dns-benign", "http-benign", "tls-benign")
ORACLE_SIDS = (2032091, 2031459, 2100498, 2001597, CANARY_SID)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def read_frames(path: Path) -> list[bytes]:
    raw = path.read_bytes()
    if len(raw) > 4 * 1024 * 1024 or len(raw) < 24:
        raise ValueError("source PCAP is not bounded")
    magic, major, minor, _, _, snap, link = struct.unpack("<IHHIIII", raw[:24])
    if (magic, major, minor, link) != (0xa1b2c3d4, 2, 4, 1) or snap > 65535:
        raise ValueError("source PCAP must be little-endian Ethernet PCAP v2.4")
    frames = []
    offset = 24
    while offset < len(raw):
        if len(raw) - offset < 16:
            raise ValueError("partial PCAP record")
        _, micros, size, original = struct.unpack("<IIII", raw[offset:offset + 16])
        offset += 16
        if not 14 <= size <= snap or size != original or micros >= 1_000_000 or offset + size > len(raw):
            raise ValueError("invalid or truncated PCAP record")
        frames.append(raw[offset:offset + size])
        offset += size
    if not frames:
        raise ValueError("empty source PCAP")
    return frames


def load_corpus(root: Path) -> tuple[dict[str, list[bytes]], dict[str, str]]:
    manifest = json.loads((root / "manifest.json").read_text())
    rows = {row["case_id"]: row for row in manifest["cases"]}
    if set(rows) != set(CASES):
        raise ValueError("the seven reviewed corpus cases are required")
    frames, hashes = {}, {}
    for name in CASES:
        path = root / (name + ".pcap")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if rows[name]["pcap_file"] != path.name or rows[name]["pcap_sha256"] != digest:
            raise ValueError("reviewed corpus PCAP hash differs")
        frames[name], hashes[name] = read_frames(path), digest
    return frames, hashes


def client_address(index: int) -> bytes:
    if type(index) is not int or not 0 <= index < 508:
        raise ValueError("client index exceeds the documentation-address pool")
    network = "192.0.2." if index < 254 else "203.0.113."
    return ipaddress.IPv4Address(network + str(index % 254 + 1)).packed


def rewrite_frame(frame: bytes, client: bytes, port: int) -> bytes:
    if len(client) != 4 or not 1024 <= port <= 65535:
        raise ValueError("invalid synthetic endpoint")
    packet = bytearray(frame)
    if len(packet) < 42 or packet[12:14] != b"\x08\x00" or packet[14] != 0x45:
        raise ValueError("only untagged IPv4 without options is supported")
    length = struct.unpack_from("!H", packet, 16)[0]
    fragment = struct.unpack_from("!H", packet, 20)[0]
    protocol = packet[23]
    if length + 14 > len(packet) or fragment & 0x3fff or protocol not in (6, 17):
        raise ValueError("unsupported source packet")
    outbound = packet[26:30] == CLIENT
    if not outbound and packet[30:34] != CLIENT:
        raise ValueError("source packet lacks the reviewed client endpoint")
    packet[26:30] = client if outbound else packet[26:30]
    packet[30:34] = packet[30:34] if outbound else client
    struct.pack_into("!H", packet, 34 if outbound else 36, port)
    packet[24:26] = b"\0\0"
    struct.pack_into("!H", packet, 24, checksum(bytes(packet[14:34])))
    end = length + 14
    check_offset = 50 if protocol == 6 else 40
    if end < check_offset + 2:
        raise ValueError("truncated transport header")
    packet[check_offset:check_offset + 2] = b"\0\0"
    pseudo = bytes(packet[26:34]) + struct.pack("!BBH", 0, protocol, length - 20)
    value = checksum(pseudo + bytes(packet[34:end]))
    struct.pack_into("!H", packet, check_offset, value or (65535 if protocol == 17 else 0))
    return bytes(packet)


def canary_frame(client: bytes, sequence: int, *, tag: bytes = CANARY_TEXT) -> bytes:
    if len(tag) != 9 or not 0 <= sequence <= 65535:
        raise ValueError("invalid synthetic ICMP marker")
    payload = tag + struct.pack("!I", sequence)
    icmp = struct.pack("!BBHHH", 8, 0, 0, 2800, sequence) + payload
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    destination = ipaddress.IPv4Address("198.51.100.20").packed
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), sequence, 0x4000, 64, 1, 0, client, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex("0200000000020200000000010800") + ip + icmp


def finish_tcp(data_frame: bytes) -> list[bytes]:
    """Acknowledge payload and close both directions for live passive replay.

    The original tiny offline corpus relies on EOF flushing. Live capture needs
    normal acknowledgements so detection is not deferred until flow timeout.
    """
    if data_frame[23] != 6 or data_frame[46] >> 4 != 5:
        raise ValueError("TCP completion requires the reviewed plain TCP header")
    data_bytes = struct.unpack_from("!H", data_frame, 16)[0] - 40
    sequence, acknowledgement = struct.unpack_from("!II", data_frame, 38)
    after = sequence + data_bytes

    def control(reverse, seq, ack, flags):
        packet = bytearray(data_frame[:54])
        if reverse:
            packet[:12] = packet[6:12] + packet[:6]
            packet[26:34] = packet[30:34] + packet[26:30]
            packet[34:38] = packet[36:38] + packet[34:36]
        struct.pack_into("!H", packet, 16, 40)
        struct.pack_into("!II", packet, 38, seq, ack)
        packet[47] = flags
        packet[24:26] = packet[50:52] = b"\0\0"
        struct.pack_into("!H", packet, 24, checksum(bytes(packet[14:34])))
        pseudo = bytes(packet[26:34]) + struct.pack("!BBH", 0, 6, 20)
        struct.pack_into("!H", packet, 50, checksum(pseudo + bytes(packet[34:])))
        return bytes(packet)

    return [control(True, acknowledgement, after, 0x10),
            control(False, after, acknowledgement, 0x11),
            control(True, acknowledgement, after + 1, 0x11),
            control(False, after + 1, acknowledgement + 1, 0x10)]


def block_frames(corpus: dict[str, list[bytes]], index: int) -> list[bytes]:
    client = client_address(index)
    output = []
    flow = 0

    def append(name):
        nonlocal flow
        flow += 1
        frames = [rewrite_frame(frame, client, 12000 + flow) for frame in corpus[name]]
        if frames[-1][23] == 6:
            frames.extend(finish_tcp(frames[-1]))
        output.extend(frames)

    for name in CASES[:4]:
        append(name)
    output.append(canary_frame(client, index))
    benign = CASES[4:]
    step = 0
    while len(output) < BLOCK_PACKETS:
        name = benign[step % len(benign)]
        step += 1
        size = len(corpus[name]) + (4 if corpus[name][0][23] == 6 else 0)
        if size > BLOCK_PACKETS - len(output):
            name = "dns-benign"
        append(name)
    if len(output) != BLOCK_PACKETS:
        raise ValueError("profile block is not exactly 1000 packets")
    return output


def build_profile(corpus_root: Path, destination: Path, blocks: int) -> dict:
    if type(blocks) is not int or not 1 <= blocks <= MAX_BLOCKS:
        raise ValueError("profile must contain from 1 to 500 blocks")
    corpus, source_hashes = load_corpus(corpus_root)
    packets = packet_bytes = 0
    with destination.open("xb") as output:
        output.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index in range(blocks):
            for frame in block_frames(corpus, index):
                output.write(struct.pack("<IIII", 1796688000 + packets // 1_000_000, packets % 1_000_000, len(frame), len(frame)))
                output.write(frame)
                packets += 1
                packet_bytes += len(frame)
    return {"pcap_file": destination.name, "pcap_sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
            "blocks": blocks, "packets": packets, "l2_packet_bytes": packet_bytes,
            "expected_primary_alerts": {str(sid): blocks for sid in ORACLE_SIDS},
            "source_pcap_sha256": source_hashes}


def build_canary_burst(destination: Path, packets: int = 1200) -> dict:
    if type(packets) is not int or not 1001 <= packets <= 1500:
        raise ValueError("queue-pressure burst must be from 1001 to 1500 packets")
    packet_bytes = 0
    with destination.open("xb") as output:
        output.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index in range(packets):
            frame = canary_frame(client_address(index % 508), index)
            output.write(struct.pack("<IIII", 1796688000, index, len(frame), len(frame)))
            output.write(frame)
            packet_bytes += len(frame)
    return {"pcap_file": destination.name, "pcap_sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
            "packets": packets, "l2_packet_bytes": packet_bytes,
            "expected_primary_alerts": {str(CANARY_SID): packets}}
