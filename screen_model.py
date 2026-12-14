"""Bounded model of the reviewed 3.2.2 Xtensa screen, with no I/O."""

from struct import pack

import capstone as cs

BASE = 0x41FA0000
SCALE = 0x3FCAE0EE
DATA_Q = 0x3C180380
CLOUD_Q = 0x3C18037C
STACK = 0x3FCB4000
FRAMES = 0x420171B4


def crcbyte(x, crc):
    crc ^= x
    for _ in range(8):
        crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc & 65535


def crc16(data):
    crc = 65535
    for x in data:
        crc = crcbyte(x, crc)
    return crc.to_bytes(2, "little")


def expected_frame(start, words):
    raw = pack(">BBHHB", 2, 16, start, len(words), 2 * len(words)) + pack(
        ">" + str(len(words)) + "H", *words
    )
    return raw + crc16(raw)


class Screen:
    """Small Xtensa interpreter for the reviewed trial sites.

    The CPU window rotates at call8. Hardware I/O, queues, libc, the standard
    CRC byte function and BLE status dispatch are modeled at their boundaries.
    """

    def __init__(self, image):
        self.image = image
        self.md = cs.Cs(cs.CS_ARCH_XTENSA, cs.CS_MODE_XTENSA_ESP32S3)
        self.ins = {}
        self.mem = {}
        self.queued = []
        self.fail = False
        self.stale = False

    def read(self, a, n):
        if 0x42000020 <= a < 0x42114A5C:
            return int.from_bytes(self.image[a - BASE : a - BASE + n], "little")
        return sum(self.mem[a + i] << (8 * i) for i in range(n))

    def put(self, a, n, v):
        for i in range(n):
            self.mem[a + i] = (v >> (8 * i)) & 255

    def decode(self, pc):
        if pc not in self.ins:
            raw = self.image[pc - BASE : pc - BASE + 4]
            if pc == 0x4201720C and raw[:2] == b"\x8c\x48":
                # Capstone 6 misses this density encoding of beqz.n a8, +8.
                self.ins[pc] = (2, "beqz.n", ["a8", ". +8"])
            else:
                i = next(self.md.disasm(raw, pc, count=1), None)
                if i is None:
                    raise ValueError(f"Cannot decode {pc:#x}: {raw.hex()}")
                self.ins[pc] = (
                    i.size,
                    i.mnemonic,
                    i.op_str.split(", ") if i.op_str else [],
                )
        return self.ins[pc]

    def run(self, pc, registers, limit=1500):
        r = dict(registers)

        def val(s):
            return r[s] if s.startswith("a") else int(s.removeprefix(". "), 0)

        for _ in range(limit):
            size, op, ops = self.decode(pc)
            nxt = pc + size
            if op == "retw.n":
                return
            if op in ("memw", "entry"):
                pass
            elif op == "j":
                nxt = pc + val(ops[0])
                if nxt == 0x4200CBB7:
                    return
            elif op in ("call8", "callx8"):
                address = (pc & ~3) + val(ops[0]) if op == "call8" else val(ops[0])
                if address == FRAMES:
                    self.run(
                        address,
                        {"a1": STACK, "a2": r["a10"], "a3": r["a11"], "a4": r["a12"]},
                    )
                    return
                if address == 0x4210410C:
                    # The actual Xtensa routine masks both arguments at
                    # 0x4210410f and 0x42104112 before the XOR loop.
                    response = crcbyte(r["a10"] & 255, r["a11"] & 65535)
                elif address == 0x4038BB74:
                    if (r["a10"], r["a11"], r["a12"], r["a13"]) != (
                        0x8888,
                        STACK,
                        10,
                        0,
                    ):
                        raise AssertionError("Wrong queue or parameters")
                    n = self.read(STACK, 1)
                    raw = bytes(self.read(STACK + i, 1) for i in range(1, n + 1))
                    if raw[-2:] != crc16(raw[:-2]):
                        raise AssertionError("CRC differs")
                    self.queued.append(raw)
                    if self.stale:
                        self.put(SCALE, 2, 0x1234)
                    response = 0 if self.fail else 1
                elif address == 0x420F84B4:
                    fmt = r["a11"] - 0x3C120000
                    assert self.image[fmt : fmt + 9] == b"%d.%d.%d\0"
                    self.ble = f"{r['a12']}.{r['a13']}.{r['a14']}"
                    response = len(self.ble)
                elif address == 0x40001248:
                    response = len(self.ble)
                elif address == 0x42012474:
                    assert (r["a11"], r["a12"]) == (len(self.ble), 0xF7)
                    return
                elif address == 0x42016F28:
                    assert (r["a10"], r["a11"], r["a12"]) == (6, STACK + 0, 18)
                    self.cloud = self.read(r["a11"] + 16, 2)
                    return
                else:
                    raise ValueError(f"Unknown call {address:#x}")
                for k in range(8, 16):
                    r.pop("a" + str(k), None)
                r["a10"] = response
            else:
                d, *args = ops
                v = [val(s) for s in args]
                a = v[0] if v else 0
                b = v[1] if len(v) > 1 else 0
                if op in (
                    "bltu",
                    "bltui",
                    "blt",
                    "bgeu",
                    "bne",
                    "beq",
                    "bnei",
                    "beqi",
                    "bnez",
                    "beqz.n",
                    "bgeui",
                ):
                    x = val(d)
                    take = {
                        "blt": x < a,
                        "bltu": x < a,
                        "bgeu": x >= a,
                        "bne": x != a,
                        "beq": x == a,
                        "bnei": x != a,
                        "beqi": x == a,
                        "bnez": x != 0,
                        "beqz.n": x == 0,
                        "bgeui": x >= a,
                        "bltui": x < a,
                    }[op]
                    if take:
                        nxt = pc + v[-1]
                elif op in ("s8i", "s16i", "s32i.n"):
                    if not STACK <= a + b < STACK + 152:
                        raise AssertionError("Outside stack")
                    self.put(a + b, {"s8i": 1, "s16i": 2, "s32i.n": 4}[op], val(d))
                else:
                    if op in ("movi", "movi.n", "mov.n"):
                        z = a
                    elif op in ("l32r", "l32i.n", "l32i", "l16ui", "l8ui"):
                        z = self.read(a + b, {"l16ui": 2, "l8ui": 1}.get(op, 4))
                    elif op in ("add.n", "addi.n", "addi", "add"):
                        z = a + b
                    elif op == "sub":
                        z = a - b
                    elif op == "extui":
                        z = (a >> b) & ((1 << v[2]) - 1)
                    elif op == "or":
                        z = a | b
                    elif op == "srli":
                        z = a >> b
                    else:
                        raise ValueError(f"Unexpected {pc:#x}: {op} {ops}")
                    r[d] = z & 0xFFFFFFFF
            pc = nxt
        raise RuntimeError("Execution did not return")

    def labels(self):
        self.run(0x4201267F, {"a1": STACK, "a8": 0})
        self.run(0x42017747, {"a1": STACK, "a10": 6, "a11": STACK, "a12": 18})
        return (self.image[0x50:0x70].split(b"\0")[0].decode(), self.ble, self.cloud)

    def emit(
        self,
        words,
        count,
        *,
        kind=5,
        connected=1,
        mode=1,
        unit=0,
        paused=0,
        fail=False,
        stale=False,
    ):
        if count not in (6, 7) or len(words) != 7:
            raise ValueError("Unexpected scale array")
        self.queued = []
        self.mem = {}
        self.fail = fail
        self.stale = stale
        for i, w in enumerate(words):
            self.put(SCALE + 2 * i, 2, w)
        self.put(0x3FCAE0E8, 1, paused)
        self.put(0x3FCA5E00, 1, 7 - count)
        self.put(0x3FCA5799, 1, kind)
        self.put(0x3FCA5640 + 0xC6, 1, connected)
        self.put(0x3FCAE0FC + 10, 2, mode)
        self.put(0x3FCAE0FC + 12, 2, unit)
        self.put(DATA_Q, 4, 0x8888)
        self.run(0x4200CC1B, {"a5": 0x3FCA5E00, "a7": SCALE})
        return self.queued
