"""Assemble the BOOKOO sender and check its behavior in the screen model."""

from hashlib import sha256
from itertools import product

from screen_model import FRAMES, SCALE, Screen, expected_frame

STATE = 0x3FCAE0FC


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def assemble():
    buf = bytearray()
    labels = {}
    fixes = []

    def pc():
        return FRAMES + len(buf)

    def mark(key):
        labels[key] = pc()

    def put(hexstr):
        buf.extend(bytes.fromhex(hexstr))

    def branch(prefix, key, bits=8):
        fixes.append((pc(), key, bits))
        put(prefix.ljust(6, "0"))

    def literal(pos):
        displacement = 0x42000000 + pos - ((pc() + 3) & ~3)
        require(displacement % 4 == 0 and -262144 <= displacement < 0, "literal")
        buf.extend(b"\x81" + (displacement // 4).to_bytes(2, "little", signed=True))

    put("368101")  # original stack allocation
    branch("2674", "serialize")  # never alter a pending status
    branch("2664", "filter")
    put("1df0")
    mark("filter")
    literal(0xDBC)
    put("921805")
    branch("6619", "serialize")  # extraction state == 1
    put("921806")
    branch("5609", "serialize", 12)  # weight mode == 0
    put("821807")
    branch("b628", "serialize")  # allow normal initial tare interval
    literal(0x11F0)
    put("820800")
    branch("6658", "serialize")  # BOOKOO
    literal(0xDD8)
    put("8208c6")
    branch("6618", "serialize")  # connected
    put("821304")
    branch("6638", "serialize")  # known connected flags
    put("2b83 8808")  # SCALE+2 is 32-bit aligned
    branch("5608", "serialize", 12)  # reserved/other accessories 1 and 2
    put("821303")
    branch("5608", "serialize", 12)  # accessory 3
    put("22a1c0 0c14")  # one word at legacy address 448
    mark("serialize")
    literal(0x1AB4)
    put("c02000 820800")
    branch("5608", "out", 12)  # OTA inhibit before either send
    put("0c29 924101 1c09 924102 209841 924103 8911 224104")
    put("424106 4a84 824107 9b98 924100 8b61 5d03 8a73")
    mark("copy")
    put("221500 209841 924600 224601 2b66 2b55")
    branch("7795", "copy")
    put("1b51 7cfb")  # CRC routine itself zero extends to 16 bits
    mark("crc")
    put("a20500")
    literal(0x128C)
    put("e00800 bd0a 1b55")
    branch("6795", "crc")
    put("a25600")
    branch("6614", "enqueue")
    put("821300")
    branch("2798", "out")  # drop sample changed during CRC
    mark("enqueue")
    literal(0x1AA4)
    put("a808 bd01 0cac 0c0d")
    literal(0x404)
    put("e00800")  # at most one original queue call
    mark("out")
    put("1df0")
    for origin, key, bits in fixes:
        distance = labels[key] - origin - 4
        require(-(1 << (bits - 1)) <= distance < (1 << (bits - 1)), f"branch to {key}")
        i = origin - FRAMES
        value = int.from_bytes(buf[i : i + 3], "little")
        require(value >> (24 - bits) == 0, "branch encoding")
        buf[i : i + 3] = (
            value | ((distance & ((1 << bits) - 1)) << (24 - bits))
        ).to_bytes(3, "little")
    require(len(buf) <= 196, f"sender space exceeded, {len(buf)} bytes")
    return bytes(buf)


class TestScreen(Screen):
    def __init__(self, image, install=True):
        super().__init__(image)
        self.seconds = 0
        self.change = None
        self.crc_index = 0
        if install:
            code = assemble()
            pc = FRAMES
            destinations = set()
            for i in self.md.disasm(code, FRAMES):
                require(i.address == pc, "disassembly gap")
                args = i.op_str.split(", ") if i.op_str else []
                self.ins[pc] = (i.size, i.mnemonic, args)
                if i.mnemonic.startswith("b"):
                    destinations.add(pc + int(args[-1].removeprefix(". "), 0))
                pc += i.size
            require(
                pc == FRAMES + len(code) and destinations <= self.ins.keys(),
                "instruction boundaries",
            )
            require(
                SCALE % 4 == 2 and self.read(0x42000DB0, 4) == SCALE, "unaligned source"
            )
            require(self.read(0x42000DBC, 4) == STATE, "unrecognized state buffer")
            require(
                self.read(0x4200128C, 4) == 0x4210410C
                and self.read(0x42104112, 3) == 0xF43030,
                "CRC seed masking",
            )

    def read(self, a, size):
        if a == STATE + 14 and size == 2:
            return self.seconds
        if a == 0x4200128C and size == 4:
            self.crc_index += 1
            if self.change and self.crc_index == self.change[0]:
                self.put(*self.change[1:])
        return super().read(a, size)

    def packet(self, words, n=6, *, seconds=19, change=None, **kw):
        self.seconds = seconds
        self.change = change
        self.crc_index = 0
        return self.emit(words, n, **kw)


def cases(image):
    patched = TestScreen(image)
    original = TestScreen(image, False)
    code = assemble()
    require(
        patched.labels() == original.labels() == ("st77903_qspi_v322", "3.2.2", 322),
        "identity changed",
    )
    print(
        "Offline only. Sender occupies",
        len(code),
        "bytes. SHA-256",
        sha256(code).hexdigest(),
    )
    total = rerouted = 0
    for n, mode, unit, kind, conn, flags, seconds in product(
        (6, 7), (0, 1, 2, 5, 10, 12), (0, 1), (5, 8), (0, 1), (0, 3, 7), (0, 1, 2, 19)
    ):
        words = [380, 0, 0, 0, flags, 24, 0 if n == 6 else 1]
        opts = {
            "mode": mode,
            "unit": unit,
            "kind": kind,
            "connected": conn,
            "seconds": seconds,
        }
        actual = patched.packet(words, n, **opts)
        send = (
            n == 6
            and mode == 1
            and unit == 0
            and kind == 5
            and conn == 1
            and flags == 3
            and seconds >= 2
        )
        expected = (
            [expected_frame(448, [380])] if send else original.packet(words, n, **opts)
        )
        require(actual == expected and len(actual) == 1, f"route {n} {opts} {actual}")
        total += 1
        rerouted += int(send)
    print(
        total,
        "mode/length cases,",
        rerouted,
        "direct cases. Exactly one queue call for each.",
    )
    for n, i in product((6, 7), (1, 2, 3)):
        words = [379, 0, 0, 0, 3, 15, 1]
        words[i] = i
        require(
            patched.packet(words, n) == original.packet(words, n), "accessory collision"
        )
    for n, w, r, pause, fail in product(
        (6, 7),
        (-2790, 0, 1, 32, 136, 379, 380, 381, 420, 1020, 32767),
        (-30, 0, 15, 60),
        (0, 1),
        (False, True),
    ):
        words = [w & 65535, 0, 0, 0, 3, r & 65535, 0]
        result = patched.packet(words, n, paused=pause, fail=fail)
        expected = (
            []
            if pause
            else [
                expected_frame(448, words[:1])
                if n == 6
                else expected_frame(1487, words)
            ]
        )
        require(result == expected, "weight, OTA or queue failure")
    for at, w in product(range(1, 10), (379, 380, 381, 1020)):
        words = [w, 0, 0, 0, 3, 20, 0]
        require(
            patched.packet(words, change=(at, SCALE, 2, 0)) == [], "stale weight at CRC"
        )
    require(patched.image == image, "source changed")
    print(
        "6 accessory cases, 352 sample/OTA/queue cases and 36 mid-CRC changes passed."
    )
    print(
        "Model checks stop at the message queue. Physical scale freshness and the cutoff require separate verification."
    )
