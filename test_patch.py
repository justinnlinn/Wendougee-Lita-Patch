"""Run without a firmware file. These fixtures exercise isolated code blocks."""

import unittest
from hashlib import sha256
from struct import pack_into

import display_edit
import emu
import legacy_weight
from firmware_identity import IMAGE_SIZE
from reproduce import IDLE, check_display, rebuild, regions
from screen_model import BASE, DATA_Q, FRAMES, SCALE, STACK, crc16, expected_frame


def fixture():
    """Only the literal references needed by the two modeled routines."""
    image = bytearray(IMAGE_SIZE)
    for address, value in {
        0x42000028: emu.MEMCPY,
        0x42000F6C: emu.DISPLAY,
        0x42000DB0: SCALE,
        0x42000DBC: legacy_weight.STATE,
        0x4200128C: 0x4210410C,
        0x420011F0: 0x3FCA5799,
        0x42000DD8: 0x3FCA5640,
        0x42001AB4: 0x3FCAE0E8,
        0x42001AA4: DATA_Q,
        0x42000404: 0x4038BB74,
        0x42104112: 0xF43030,
    }.items():
        pack_into("<I", image, address - BASE, value)
    return image


class DisplayTests(unittest.TestCase):
    def test_all_incoming_modes_and_redraws(self):
        stock = fixture()
        patched = stock.copy()
        stock[IDLE : IDLE + 56] = display_edit.ORIGINAL
        patched[IDLE : IDLE + 56] = display_edit.REPLACEMENT
        self.assertEqual(check_display(bytes(stock), bytes(patched)), 266752)

    def test_reject_unknown_inputs(self):
        for data in (b"", fixture(), bytes(IMAGE_SIZE)):
            with self.assertRaises(ValueError):
                rebuild(data)

    def test_recorded_replacements(self):
        _, _, sender = regions()["sender"]
        self.assertEqual(
            sha256(sender).hexdigest(),
            "99cf08e3113c7175706ad7f95e063a5243092c95c0d4cdcc823acee6aa9343a2",
        )


class SenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = fixture()

    def run_sender(
        self,
        *,
        weight=380,
        seconds=2,
        count=6,
        mode=1,
        unit=0,
        kind=5,
        connected=1,
        flags=3,
        accessory=0,
        paused=False,
        change=False,
    ):
        model = legacy_weight.TestScreen(self.image)
        model.seconds = seconds
        # Discard the constructor’s literal-table validation read, as packet() does.
        model.crc_index = 0
        if change:
            model.change = (1, SCALE, 2, 0)
        words = [weight & 65535, accessory, 0, 0, flags, 24, 1]
        for i, value in enumerate(words):
            model.put(SCALE + i * 2, 2, value)
        model.put(legacy_weight.STATE + 10, 2, mode)
        model.put(legacy_weight.STATE + 12, 2, unit)
        model.put(0x3FCA5799, 1, kind)
        model.put(0x3FCA5640 + 0xC6, 1, connected)
        model.put(0x3FCAE0E8, 1, int(paused))
        model.put(DATA_Q, 4, 0x8888)
        model.run(FRAMES, {"a1": STACK, "a2": 1487, "a3": SCALE, "a4": count})
        return model.queued, words[:count]

    def test_signed_weights_and_target_boundary(self):
        self.assertEqual(crc16(b"123456789"), b"\x37\x4b")
        self.assertEqual(
            self.run_sender()[0], [bytes.fromhex("021001c0000102017cb311")]
        )
        for w in (-2790, 0, 37, 379, 380, 381, 1020):
            frames, _ = self.run_sender(weight=w)
            self.assertEqual(frames, [expected_frame(448, [w & 65535])])

    def test_standard_route(self):
        for kwargs in (
            {"seconds": 0},
            {"seconds": 1},
            {"mode": 0},
            {"unit": 1},
            {"kind": 8},
            {"connected": 0},
            {"flags": 0},
            {"accessory": 1},
            {"count": 7},
        ):
            with self.subTest(**kwargs):
                frames, words = self.run_sender(**kwargs)
                self.assertEqual(frames, [expected_frame(1487, words)])

    def test_dropped_updates(self):
        for kwargs in (
            {"paused": True},
            {"count": 7, "paused": True},
            {"count": 5},
            {"count": 8},
            {"change": True},
        ):
            with self.subTest(**kwargs):
                self.assertEqual(self.run_sender(**kwargs)[0], [])


if __name__ == "__main__":
    unittest.main()
