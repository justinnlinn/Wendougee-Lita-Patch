"""Offline reproduction of the tested Lita-BA 3.2.2 screen image."""

import argparse
import json
import struct
from hashlib import sha256
from pathlib import Path

import display_edit
import emu
import legacy_weight
from firmware_identity import IDLE_SHA256, IMAGE_SIZE, STOCK_SHA256, WORKING_SHA256

REGIONS = Path(__file__).with_name("regions.json")
IDLE = 0x778E9
SENDER = 0x771B4


def check(condition, message):
    if not condition:
        raise ValueError(message)


def seal(data):
    """Rebuild the ESP checksum and appended digest for this layout only."""
    check(len(data) == IMAGE_SIZE, "Wrong file size")
    check(
        data[:2] == b"\xe9\x05" and data[12:14] == b"\x09\0" and data[23] == 1,
        "Unexpected ESP32-S3 header",
    )
    result = bytearray(data)
    cursor, checksum = 24, 0xEF
    for segment in range(data[1]):
        check(cursor + 8 <= len(data) - 33, "Segment header outside image")
        address, size = struct.unpack_from("<II", data, cursor)
        start = cursor + 8
        cursor = start + size
        if segment == 2:
            check(
                (start, address, size) == (0x60020, 0x42000020, 0x114A3C),
                "Unexpected code layout",
            )
        check(cursor <= len(data) - 33 and size % 4 == 0, "Invalid segment length")
        for byte in data[start:cursor]:
            checksum ^= byte
    check((cursor | 15) == len(data) - 33, "Unexpected footer")
    result[-33] = checksum
    result[-32:] = sha256(result[:-32]).digest()
    return bytes(result)


def regions():
    """Compare both generated routines with the verified release bytes."""
    reference = json.loads(REGIONS.read_bytes())
    blocks = {}
    for name, start, count, generated in (
        ("idle", IDLE, 56, display_edit.REPLACEMENT),
        ("sender", SENDER, 196, legacy_weight.assemble()),
    ):
        entry = reference[name]
        old, new = bytes.fromhex(entry["stock"]), bytes.fromhex(entry["installed"])
        check((entry["offset"], entry["count"]) == (start, count), f"{name} bounds")
        check(len(old) == len(new) == count and generated == new, f"{name} bytes")
        blocks[name] = (slice(start, start + count), old, new)
    check(blocks["idle"][1] == display_edit.ORIGINAL, "Original idle code")
    return blocks


def rebuild(data):
    """Accept only the exact stock or working image. Return all stages in memory."""
    check(len(data) == IMAGE_SIZE, "Wrong file size")
    identity = sha256(data).hexdigest()
    check(identity in (STOCK_SHA256, WORKING_SHA256), "Unrecognized input SHA-256")
    check(seal(data) == data, "Invalid ESP footer")
    blocks = regions()
    stock = bytearray(data)
    for area, old, new in blocks.values():
        check(
            data[area] == (old if identity == STOCK_SHA256 else new), "Region mismatch"
        )
        stock[area] = old
    stock = seal(stock)
    check(sha256(stock).hexdigest() == STOCK_SHA256, "Stock reconstruction failed")
    idle = bytes(display_edit.build(stock))
    check(sha256(idle).hexdigest() == IDLE_SHA256, "Display step failed")
    area, original, sender = blocks["sender"]
    check(idle[area] == original, "Display edit changed sender")
    candidate = bytearray(idle)
    candidate[area] = sender
    result = seal(candidate)
    check(sha256(result).hexdigest() == WORKING_SHA256, "Final image differs")
    if identity == WORKING_SHA256:
        check(data == result, "Reproduction differs from input")
    return stock, idle, result


def check_display(stock, result):
    old, new = emu.decode(stock), emu.decode(result)
    total = 0
    for case in emu.cases():
        state, previous, mode, a, b = case
        expected = None if state in (5, 10) else mode
        redraws = int(previous != 0 and mode == 0) + ((a ^ b) & 1)
        check(emu.execute(old, *case) == (True, redraws, expected), "Stock display")
        target = 0 if expected == 2 else expected
        check(emu.execute(new, *case) == (True, redraws, target), "Patched display")
        total += 1
    check(total == 266752, "Missing display comparisons")
    return total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Local stock or final 3.2.2 image")
    parser.add_argument(
        "--output", type=Path, help="Optional new output file. Never overwrites."
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with Python assertions enabled")
    try:
        check(
            args.image.is_file() and args.image.stat().st_size == IMAGE_SIZE,
            "Wrong input or file size",
        )
        stock, idle, result = rebuild(args.image.read_bytes())
        comparisons = check_display(stock, result)
        print(f"{comparisons:,} display comparisons passed.")
        legacy_weight.cases(idle)
        print(f"Verified {len(result):,} bytes, SHA-256 {sha256(result).hexdigest()}")
        if args.output is not None:
            with args.output.open("xb") as out:
                out.write(result)
            check(args.output.read_bytes() == result, "Output verification failed")
            print(f"Wrote {args.output}")
    except (ValueError, OSError, KeyError, AssertionError) as error:
        parser.error(str(error) or "Model check failed")


if __name__ == "__main__":
    main()
