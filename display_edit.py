"""Build the guard-preserving v322 screen firmware patch from the exact stock image."""

import hashlib
import struct

from firmware_identity import IDLE_SHA256, STOCK_SHA256

PATCH_ADDRESS = 0x420178E9

ORIGINAL = bytes.fromhex(
    "82 61 04 40 a4 20 81 ce a1 e0 08 00 88 41 20 20 04 8c 78 82 14 05 56 28 00 65 e0 ff "
    "82 14 0e 80 80 04 27 18 02 a5 df ff 81 96 a5 98 08 26 59 07 26 99 04 92 14 05 99 08"
)
REPLACEMENT = bytes.fromhex(
    "89 41 ad 04 81 ce a1 e0 08 00 88 41 8c 78 82 14 05 56 28 00 a5 e0 ff "
    "82 14 0e 20 88 30 07 68 02 e5 df ff "
    "81 98 a5 98 08 26 59 0c 26 99 09 92 14 05 66 29 01 0c 09 99 08"
)


def build(stock):
    if hashlib.sha256(stock).hexdigest() != STOCK_SHA256:
        raise ValueError("stock.bin does not match the expected v322 image")

    segments = []
    cursor = 24
    for _ in range(stock[1]):
        address, length = struct.unpack_from("<II", stock, cursor)
        data_offset = cursor + 8
        segments.append((address, length, data_offset))
        cursor = data_offset + length

    address, length, data_offset = segments[2]
    patch_offset = data_offset + PATCH_ADDRESS - address
    patch_end = patch_offset + len(ORIGINAL)
    if not data_offset <= patch_offset < patch_end <= data_offset + length:
        raise ValueError("patch range lies outside the expected IROM segment")
    if stock[patch_offset:patch_end] != ORIGINAL or len(ORIGINAL) != len(REPLACEMENT):
        raise ValueError("original patch bytes or replacement size did not match")

    image = bytearray(stock)
    image[patch_offset:patch_end] = REPLACEMENT
    checksum_offset = (cursor & ~15) + 15
    checksum = 0xEF
    for _, length, data_offset in segments:
        for value in image[data_offset : data_offset + length]:
            checksum ^= value
    image[checksum_offset] = checksum

    footer = checksum_offset + 1
    image[footer:] = hashlib.sha256(image[:footer]).digest()
    if hashlib.sha256(image).hexdigest() != IDLE_SHA256:
        raise ValueError("rebuilt image does not match the verified output hash")
    return image
