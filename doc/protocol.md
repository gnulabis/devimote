<!--
SPDX-FileCopyrightText: 2026 Dimitris Lampridis <dlampridis@gmail.com>
SPDX-FileCopyrightText: 2026 Renaud Bruyeron <bruyeron@gmail.com>

SPDX-License-Identifier: CC0-1.0
-->

# UDP protocol

The protocol of Devialet Expert amplifiers has no official documentation. This description
was reverse-engineered from network captures. "Pro" means hardware with the Core Infinity
board. All multi-byte values are big-endian.

| Direction         | UDP port | Content                      |
|-------------------|----------|------------------------------|
| Amplifier → hosts | 45454    | Status packets, broadcast    |
| Host → amplifier  | 45455    | Command packets              |

## Checksum

Command packets and non-Pro status packets use CRC-16/CCITT-FALSE (initial value `0xFFFF`). The check value for the
ASCII string `123456789` is `0x29B1`.

## Status packet

The amplifier broadcasts its status several times per second. Pro status packets are 598
bytes long and have a longer channel list, which moves the fields after it. Offsets are in
bytes from the start of the packet, and a status packet starts with `0x44 0x61`.

| Field          | Non-Pro       | Pro           | Encoding                              |
|----------------|---------------|---------------|---------------------------------------|
| Device name    | 19–49         | 19–49         | UTF-8, NUL-padded                     |
| Channel list   | 52–306        | 52–561        | 17-byte entries, one per channel      |
| Power          | 307, bit 7    | 562, bit 7    | 1 when on                             |
| Mute           | 308, bit 1    | 563, bit 1    | 1 when muted                          |
| Active channel | 308, bits 2–5 | 563, bits 2–5 | Channel index                         |
| Volume         | 310           | 565           | dB = (raw − 195) / 2                  |
| CRC            | last 2 bytes  | none          | Computed over all the preceding bytes |

Each channel list entry is an ASCII flag (`1` if the channel is enabled) followed by a
16-byte NUL-padded UTF-8 name.

The following is not known:

- How an active channel index above 15 is reported by Pro amplifiers.
- The meaning of bit 0 of byte 562 and bit 7 of byte 563 in Pro packets.

## Command packet

Command packets are 142 bytes long. Unused bytes are zero.

| Offset | Content                                                   |
|--------|-----------------------------------------------------------|
| 0–1    | Header `0x44 0x72`                                        |
| 2–3    | Packet counter, incremented for every packet sent         |
| 4–5    | Packet counter divided by two, rounded down               |
| 6      | Boolean argument                                          |
| 7      | Opcode                                                    |
| 8–11   | Value argument, float32                                   |
| 12–13  | CRC over bytes 0–11                                       |

| Opcode | Command       | Argument                          |
|--------|---------------|-----------------------------------|
| `0x01` | Power         | Boolean: 1 for on, 0 for standby  |
| `0x04` | Set volume    | Value: volume in dB               |
| `0x05` | Select source | Value: channel index              |
| `0x07` | Mute          | Boolean: 1 to mute, 0 to unmute   |

The library sends each command several times, because UDP does not guarantee delivery. The
packet counter is incremented for each repetition.

The `wireshark` directory contains dissectors for inspecting captures.
