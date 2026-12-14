"""Execute the v322 status-handler block with modeled memcpy and redraw calls.

This deliberately recognizes only the instruction forms in the two reviewed
blocks. The unit bit, old mode, incoming mode and display state are independent.
"""

from struct import unpack_from

START = 0x420178E9
JOIN = 0x42017921
IROM_BASE = 0x42000000
IROM_FILE = 0x60000
MEMCPY = 0x400011F4
REDRAW = 0x42017708
DISPLAY = 0x3FCA5DFC

# Fixed operands are spelled out here. Branch offsets and literals are
# decoded from the images so that a misdirected jump cannot silently pass.
INSTRUCTIONS = {
    bytes.fromhex("82 61 04"): "save_old_mode",
    bytes.fromhex("89 41"): "save_old_mode",
    bytes.fromhex("40 a4 20"): "set_copy_destination",
    bytes.fromhex("ad 04"): "set_copy_destination",
    bytes.fromhex("e0 08 00"): "call_copy",
    bytes.fromhex("88 41"): "restore_old_mode",
    bytes.fromhex("20 20 04"): "mask_old_unit",
    bytes.fromhex("82 14 05"): "read_mode_a8",
    bytes.fromhex("82 14 0e"): "read_flags",
    bytes.fromhex("80 80 04"): "mask_new_unit",
    bytes.fromhex("20 88 30"): "xor_flags",
    bytes.fromhex("98 08"): "read_display",
    bytes.fromhex("92 14 05"): "read_mode_a9",
    bytes.fromhex("0c 09"): "zero_a9",
    bytes.fromhex("99 08"): "store_display",
}
BRANCHES = {
    b"\x27\x18": "units_equal",
    b"\x07\x68": "unit_unchanged",
    b"\x26\x59": "state_5",
    b"\x26\x99": "state_10",
    b"\x66\x29": "mode_not_2",
}


def signed(value, width):
    sign = 1 << (width - 1)
    return (value ^ sign) - sign


def decode(image):
    pc = START
    program = {}
    while pc < JOIN:
        offset = IROM_FILE + pc - IROM_BASE
        first = image[offset]
        size = 2 if 8 <= first & 15 <= 13 else 3
        raw = image[offset : offset + size]
        word = int.from_bytes(raw, "little")
        argument = None
        if raw in INSTRUCTIONS:
            operation = INSTRUCTIONS[raw]
        elif first == 0x81:
            operation = "literal"
            pointer = ((pc + 3) & ~3) + ((word >> 8) - 65536) * 4
            if pointer not in (0x42000028, 0x42000F6C):
                raise ValueError(f"unexpected literal address {pointer:#x}")
            (argument,) = unpack_from("<I", image, IROM_FILE + pointer - IROM_BASE)
        elif first & 0x3F == 0x25:
            operation = "redraw"
            argument = (pc & ~3) + 4 + signed(word >> 6, 18) * 4
        elif first == 0x8C and raw[1] & 15 == 8:
            operation = "old_mode_zero"
            argument = pc + 4 + (raw[1] >> 4)
        elif first == 0x56 and raw[1] & 15 == 8:
            operation = "new_mode_nonzero"
            argument = pc + 4 + signed(word >> 12, 12)
        elif raw[:2] in BRANCHES:
            operation = BRANCHES[raw[:2]]
            argument = pc + 4 + signed(raw[2], 8)
        else:
            raise ValueError(f"unrecognized instruction at {pc:#x}: {raw.hex()}")
        program[pc] = (operation, pc + size, argument)
        pc += size
    if pc != JOIN:
        raise ValueError("instruction overlaps the stock continuation")
    return program


def execute(program, current, previous, incoming, old_flags, new_flags):
    a2, a8 = old_flags, previous
    a9 = saved = None
    destination_ready = copied = False
    redraws = 0
    stored = None
    pc = START
    while pc != JOIN:
        op, next_pc, arg = program[pc]
        if op == "save_old_mode":
            saved = a8
        elif op == "set_copy_destination":
            destination_ready = True
        elif op == "literal":
            a8 = arg
        elif op == "call_copy":
            if a8 != MEMCPY or not destination_ready or copied:
                raise ValueError("unexpected status-copy call")
            copied = True
        elif op == "restore_old_mode":
            a8 = saved
        elif op == "mask_old_unit":
            a2 &= 1
        elif op == "read_mode_a8":
            a8 = incoming if copied else previous
        elif op == "redraw":
            if arg != REDRAW or not copied:
                raise ValueError("unexpected redraw call")
            redraws += 1
        elif op == "read_flags":
            a8 = new_flags if copied else old_flags
        elif op == "mask_new_unit":
            a8 &= 1
        elif op == "xor_flags":
            a8 ^= a2
        elif op == "read_display":
            if a8 != DISPLAY:
                raise ValueError("wrong display read address")
            a9 = current
        elif op == "read_mode_a9":
            a9 = incoming if copied else previous
        elif op == "zero_a9":
            a9 = 0
        elif op == "store_display":
            if a8 != DISPLAY or stored is not None:
                raise ValueError("unexpected display write")
            stored = a9
        else:
            take = (
                (op == "old_mode_zero" and a8 == 0)
                or (op == "new_mode_nonzero" and a8 != 0)
                or (op == "units_equal" and a8 == a2)
                or (op == "unit_unchanged" and a8 & 1 == 0)
                or (op == "state_5" and a9 == 5)
                or (op == "state_10" and a9 == 10)
                or (op == "mode_not_2" and a9 != 2)
            )
            if take:
                if not pc < arg <= JOIN:
                    raise ValueError(f"invalid branch target {arg:#x}")
                next_pc = arg
        pc = next_pc
    return copied, redraws, stored


def cases():
    # Cover all 16-bit board modes with each guard and two ordinary states.
    for current in (0, 1, 5, 10):
        for incoming in range(65536):
            yield current, 1, incoming, 0, 0
    # High flag bits must have no effect. Exercise both redraws together too.
    for current in range(12):
        for previous in (0, 1, 2, 65535):
            for incoming in (0, 1, 2, 6, 10, 65535):
                for old in (0, 1, 0xFFFE, 0xFFFF):
                    for new in (0, 1, 0xAAAA, 0x5555):
                        yield current, previous, incoming, old, new
