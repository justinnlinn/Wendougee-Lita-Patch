# Wendougee Lita Patch

This screen patch keeps the **Wendougee Lita-BA** temperature visible in place of the animated idle faces. During weight-based shots, it sends the BOOKOO scale reading to the V211 controller so the machine can stop at the target weight.

> [!WARNING]
> **Disclaimer — use at your own risk.** This unofficial project has no affiliation with or endorsement from Wendougee or BOOKOO. The patch is provided without warranty.
>
> Only one machine with **screen firmware 3.2.2 and controller V211** has been tested. An incompatible image may prevent the display from starting. A lost or frozen scale reading can prevent automatic stopping. Supervise each shot and be ready to stop it manually.

## What was tested

On 14 December 2026, the owner confirmed that a shot stopped automatically with a 38 g target configured. The final cup weight and flow rate were not recorded. This single test does not establish cutoff accuracy or repeatability.

## Run the tests

Use Python 3.11 or newer. The tests use Capstone with Xtensa support. They run offline after installation and need no firmware file, Bluetooth connection or coffee machine.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
```

The tests compare 266,752 display cases and exercise the sender with simulated scale readings, status updates, tare, an interrupted measurement and update mode. The weight tests check the message that enters the queue. They cannot check the pump or the physical stop.

## Reproduce the working build

Supply a local copy of either the matching stock image or the final working image. The script checks the entire input before applying changes. A version label alone is insufficient.

```sh
# Verify an existing working file in memory
python reproduce.py /path/to/working.bin

# Rebuild from a matching stock file and save to a new path
python reproduce.py /path/to/stock.bin --output lita-322-bookoo.bin
```

Both commands verify the image layout, ESP checksum, hashes, generated instructions and model tests. The working-file path first recovers the stock code in memory and checks its identity. Output is optional and an existing file is never overwritten.

| Image | SHA-256 |
| --- | --- |
| Accepted stock 3.2.2 | `5fc0ae358860991d3ba4ef5822e3e036ca6ded6d691c1ae37e50855c89ff96cd` |
| Working 3.2.2 with both edits | `f9fba182b9fcaa27f861ba2d90c6e564a185963e42c363630d852c378ce20049` |

The final file is 1,670,640 bytes. The earlier temperature-only file is an intermediate build and the script rejects it as an input.

## Why the weight change was necessary

Pairing and auto-tare worked, and the dial displayed the scale's local grams. E-Bar still reported zero weight and weight-based shots ran past the target. Changing the rate alone did not restore automatic stopping.

With a 3.7 g dry load, the screen reported 37 tenths of a gram at register 1487. The controller's weight fields at 1412 and 1415 remained zero. Sending the same reading to register 448 made both fields read 37. This established a working input on the tested V211 board.

| Change | File offset | Behavior to preserve |
| --- | --- | --- |
| [Idle display](display_edit.py) | `0x778E9`, 56 bytes | Map display mode 2 to 0. Keep the startup and Bluetooth guards in states 5 and 10. Leave raw controller state intact. |
| [BOOKOO sender](legacy_weight.py) | `0x771B4`, 196 bytes | During eligible weight shots send the measured signed weight in tenths to register 448. Keep the normal 1487 route for idle, tare, volume mode and pending status. |

The sender checks for the ordinary six-word frame, active weight mode, at least two elapsed seconds, a connected BOOKOO and clear accessory fields. It uses the existing queue once at most, drops a direct sample that changes during checksum calculation and suppresses sends during an update. It does not issue a separate stop command. A frozen scale can still leave an old reading.

## Scope and maintenance

- [Reference regions](regions.json) and [image identities](firmware_identity.py) pin the tested bytes. [Display](emu.py) and [sender](screen_model.py) models cover the reviewed routines.
- Keep the sender unchanged during display work and preserve the idle handler during weight work. Review new vendor builds independently. These offsets and register assumptions are specific to the tested pairing.
- This project has no wireless installer, device-control interface, full firmware images or machine records. Keep the private backup and reports separately. No controller, boiler or pump firmware is modified.
