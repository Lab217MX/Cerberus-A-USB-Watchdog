#!/usr/bin/env python3
"""Convert Cerberus Sniffer serial output into a USB 2.0 pcapng capture.

The firmware (Software/Cerberus/sniffer_mode.cpp) prints one line per USB
packet over the CDC console:

    [  6430160] SETUP addr=0 ep=0 [OK]
      [   6430178] DATA0 len=8   80 06 00 01 00 00 08 00  [OK]
        [   6430183] ACK

This tool rebuilds the on-wire packet bytes (PID .. CRC, no SYNC, no bit
stuffing) and writes a pcapng file with LINKTYPE_USB_2_0 (288), decodable by
Wireshark/tshark as USB 2.0. It reads either a saved text log or a live
/dev/ttyACM* port.

Format decisions (see also the summary printed on exit):
  * DATA payloads are printed in full (up to 64 bytes, the Full-Speed maximum).
    Older logs written by previous firmware truncated them to 32 bytes plus
    "..."; without the full payload the CRC16 cannot be reconstructed, so any
    such line is still dropped and counted as "truncated".
  * The firmware validates the CRC but never prints the received CRC bytes.
    Packets flagged [CRC_ERR] are therefore kept, with the *correct* CRC
    recomputed (the bad CRC value cannot be reproduced). They are counted
    separately so the analysis can still see that the packet was bad.
  * Timestamps are the device microsecond counter as-is (they count from
    boot, so absolute packet times are relative to device start). The 32-bit
    counter wraps every ~71.6 min; wraps are unwrapped into 64 bits.
  * Lines that are not packets (banner, stats, HID continuation) are
    ignored and counted.
"""

import argparse
import re
import struct
import sys
import time

# Full PID byte = nibble | (~nibble << 4).
PID_BYTES = {
    "OUT": 0xE1,
    "IN": 0x69,
    "SOF": 0xA5,
    "SETUP": 0x2D,
    "DATA0": 0xC3,
    "DATA1": 0x4B,
    "ACK": 0xD2,
    "NAK": 0x5A,
    "STALL": 0x1E,
    "PRE": 0x3C,
}

TOKENS = {"OUT", "IN", "SOF", "SETUP"}
DATA_PIDS = {"DATA0", "DATA1"}
MAX_PRINTED_PAYLOAD = 64

# "<indent>[%10lu] <label padded to 5 chars>..."
LINE_RE = re.compile(r"^\s*\[\s*(\d+)\]\s+([A-Z][A-Z0-9]*)\s*(.*)$")
CRC_MARK_RE = re.compile(r"\[(OK|CRC_ERR)\]\s*$")
ADDR_EP_RE = re.compile(r"addr=(\d+)\s+ep=(\d+)")
FRAME_RE = re.compile(r"frame=(\d+)")
LEN_RE = re.compile(r"^len=(\d+)\s*(.*)$")
HEX_BYTE_RE = re.compile(r"^[0-9A-Fa-f]{2}$")

PCAPNG_SHB = struct.pack(
    "<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28
)
# IDB: linktype 288, snaplen 65535, option if_tsresol = 6 (microseconds).
PCAPNG_IDB = (
    struct.pack("<IIHHI", 1, 32, 288, 0, 65535)
    + struct.pack("<HHB3x", 9, 1, 6)
    + struct.pack("<HH", 0, 0)
    + struct.pack("<I", 32)
)
EPB_HEADER = struct.Struct("<IIIIIII")
EPB_TRAILER = struct.Struct("<I")
TS_WRAP = 1 << 32
TS_WRAP_THRESHOLD = 1 << 31


def crc5_usb(value11):
    """USB CRC5 over 11 bits, LSB first (poly 0x14 reflected, xorout 0x1F)."""
    crc = 0x1F
    for i in range(11):
        feedback = (crc & 1) ^ ((value11 >> i) & 1)
        crc >>= 1
        if feedback:
            crc ^= 0x14
    return crc ^ 0x1F


def crc16_usb(payload):
    """USB CRC16 over the payload (poly 0xA001 reflected, init/xorout 0xFFFF)."""
    crc = 0xFFFF
    for byte in payload:
        for bit in range(8):
            feedback = (crc & 1) ^ ((byte >> bit) & 1)
            crc >>= 1
            if feedback:
                crc ^= 0xA001
    return crc ^ 0xFFFF


def build_token(pid, value11):
    word = (value11 & 0x7FF) | (crc5_usb(value11) << 11)
    return bytes((pid, word & 0xFF, word >> 8))


def build_packet(label, addr, ep, frame, payload):
    pid = PID_BYTES[label]
    if label in TOKENS:
        value = frame & 0x7FF if label == "SOF" else (addr & 0x7F) | ((ep & 0x0F) << 7)
        return build_token(pid, value)
    if label in DATA_PIDS:
        crc = crc16_usb(payload)
        return bytes((pid,)) + payload + struct.pack("<H", crc)
    return bytes((pid,))


def encode_epb(timestamp_us, packet):
    pad = (-len(packet)) & 3
    total = 32 + len(packet) + pad
    header = EPB_HEADER.pack(
        6, total, 0,
        (timestamp_us >> 32) & 0xFFFFFFFF,
        timestamp_us & 0xFFFFFFFF,
        len(packet), len(packet),
    )
    return header + packet + b"\x00" * pad + EPB_TRAILER.pack(total)


class TimestampUnwrapper:
    """Turn the wrapping 32-bit device microsecond counter into 64 bits."""

    def __init__(self):
        self._previous = None
        self._offset = 0

    def unwrap(self, raw):
        if self._previous is not None:
            if raw < self._previous and (self._previous - raw) > TS_WRAP_THRESHOLD:
                self._offset += TS_WRAP
        self._previous = raw
        return raw + self._offset


class Converter:
    def __init__(self, out):
        self.out = out
        self.timestamps = TimestampUnwrapper()
        self.written = 0
        self.truncated = 0
        self.ignored = 0
        self.crc_errors = 0

    def start(self):
        self.out.write(PCAPNG_SHB)
        self.out.write(PCAPNG_IDB)

    def feed_line(self, line):
        match = LINE_RE.match(line)
        if not match:
            self.ignored += 1
            return
        timestamp_raw, label, rest = match.groups()
        if label not in PID_BYTES:
            self.ignored += 1
            return

        crc_bad = False
        marker = CRC_MARK_RE.search(rest)
        if marker:
            crc_bad = marker.group(1) == "CRC_ERR"
            rest = rest[: marker.start()].strip()
        else:
            rest = rest.strip()

        payload = b""
        addr = ep = frame = 0
        if label in TOKENS:
            if label == "SOF":
                frame_match = FRAME_RE.search(rest)
                if not frame_match:
                    self.ignored += 1
                    return
                frame = int(frame_match.group(1))
            else:
                addr_match = ADDR_EP_RE.search(rest)
                if not addr_match:
                    self.ignored += 1
                    return
                addr, ep = int(addr_match.group(1)), int(addr_match.group(2))
        elif label in DATA_PIDS:
            len_match = LEN_RE.match(rest)
            if not len_match:
                self.ignored += 1
                return
            declared = int(len_match.group(1))
            fields = len_match.group(2).split()
            if "..." in fields or declared > MAX_PRINTED_PAYLOAD:
                self.truncated += 1
                return
            try:
                payload = bytes(int(field, 16) for field in fields)
            except ValueError:
                self.ignored += 1
                return
            if len(payload) != declared:
                self.ignored += 1
                return
        elif rest:
            # Handshake / PRE carry nothing else.
            self.ignored += 1
            return

        packet = build_packet(label, addr, ep, frame, payload)
        timestamp = self.timestamps.unwrap(int(timestamp_raw))
        self.out.write(encode_epb(timestamp, packet))
        self.written += 1
        if crc_bad:
            self.crc_errors += 1

    def summary(self):
        return (
            "written=%d truncated=%d ignored=%d crc_err=%d"
            % (self.written, self.truncated, self.ignored, self.crc_errors)
        )


def convert_log(source, out):
    converter = Converter(out)
    converter.start()
    with open(source, "r", encoding="utf-8", errors="replace", newline="") as handle:
        for line in handle:
            converter.feed_line(line)
    return converter


def convert_live(port, baud, duration, out):
    try:
        import serial
    except ImportError:
        sys.stderr.write("pyserial is required for live capture (--port)\n")
        sys.exit(1)

    ser = serial.Serial(port, baud, timeout=0.2)
    converter = Converter(out)
    converter.start()
    deadline = None if duration is None else time.monotonic() + duration
    try:
        while deadline is None or time.monotonic() < deadline:
            line = ser.readline()
            if line:
                converter.feed_line(line.decode("ascii", errors="replace"))
    except KeyboardInterrupt:
        pass
    finally:
        ser.close()
    return converter


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Convert Cerberus Sniffer serial output to a USB 2.0 pcapng."
    )
    parser.add_argument(
        "files",
        nargs="+",
        metavar="FILE",
        help="log.txt OUT.pcapng, or with --port: OUT.pcapng",
    )
    parser.add_argument("--port", help="serial port for live capture (e.g. /dev/ttyACM0)")
    parser.add_argument("--baud", type=int, default=115200, help="baud rate (default 115200)")
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="live capture duration in seconds (default: until Ctrl+C)",
    )
    args = parser.parse_args(argv)

    if args.port:
        if len(args.files) != 1:
            parser.error("with --port a single positional argument (output pcapng) is required")
        source, output = None, args.files[0]
        if args.duration is not None and args.duration <= 0:
            parser.error("--duration must be positive")
    else:
        if len(args.files) != 2:
            parser.error("expected INPUT_LOG and OUTPUT_PCAPNG (or use --port with OUTPUT_PCAPNG)")
        source, output = args.files

    try:
        with open(output, "wb") as out:
            if source is None:
                converter = convert_live(args.port, args.baud, args.duration, out)
            else:
                converter = convert_log(source, out)
            out.flush()
    except OSError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1

    print(converter.summary())
    return 0


if __name__ == "__main__":
    sys.exit(main())
