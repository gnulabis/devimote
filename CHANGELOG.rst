..
   SPDX-FileCopyrightText: 2020-2026 Dimitris Lampridis <dlampridis@gmail.com>
   SPDX-License-Identifier: CC0-1.0

=========
Changelog
=========

0.3.0 - 2026-12-10
==================

Changed
-------
- The project is now ``devimote`` throughout: the distribution, the import package, the
  command-line interface (formerly ``devialet``) and its state directory.
- The ``DevialetExpertNonPro`` alias is removed. Use ``DeviMoteBackEnd``.
- The Kivy GUI script is now ``gui/devimote_gui.py``.

Added
-----
- Support for Expert Pro amplifiers: their status packets are decoded by the library and by
  the Wireshark status dissector.

Fixed
-----
- The status port can now be shared with other programs on macOS and BSD, and the CLI
  reports a port that cannot be opened instead of showing a traceback.
- Device and input names no longer include the NUL padding of the status packet.

0.2.0 - 2026-12-04
==================

Added
-----
- ``pydevialet_expert_nonpro``: the UDP communication code is now an installable,
  dependency-free Python library (distribution ``pydevialet-expert-nonpro``) that any
  application can reuse. Public API: ``DeviMoteBackEnd`` (alias ``DevialetExpertNonPro``).
- ``devialet`` command-line interface (``cli`` extra) to show the amplifier status, set the
  volume, toggle mute and power, and select the input source.
- Unit tests covering the CRC-16/CCITT-FALSE checksum (incl. the canonical ``0x29B1`` check
  value), the dB volume encoding, and status-packet decoding — no amplifier required.
- Description of the UDP protocol in ``doc/protocol.md``.

Fixed
-----
- A configured host is now enforced: status packets from other senders are ignored. This
  makes ``DEVIALET_IP`` restrict the CLI to that amplifier, instead of only warning when
  another one answers.
- The Kivy GUI no longer fails when the active channel is not in the list of enabled
  channels.
- Short, foreign and corrupted packets on the status port are now ignored, instead of
  raising an exception or being decoded. If no valid status packet arrives in time, the
  amplifier is reported as not connected.
- The Wireshark dissectors no longer depend on the ``bit32`` Lua library, which is missing
  from recent Wireshark builds.
- The Wireshark command dissector now decodes the source selection, and shows it and the
  volume as float32 values.
- Source selection now sends the channel index as a big-endian float32, as the official app
  does. The previous encoding was wrong for the lowest channel indexes.
- The command packet counter is now 16 bits wide (bytes 2-3, with ``counter >> 1`` in bytes
  4-5), as seen in captures of the official app, and wraps at 65536. Previously only the
  low byte was written and the counter wrapped at 256.

Changed
-------
- Python 3.10 or later is required.
- The volume command value is encoded with ``struct.pack`` as a big-endian float32,
  replacing the hand-rolled conversion.
- Replaced the hand-rolled CRC-16/CCITT-FALSE with ``binascii.crc_hqx`` from the standard
  library (verified equivalent via the test vectors above).
- The Kivy GUI now lives in ``gui/devimote.py`` and imports the backend from the library
  instead of embedding it; it is a standalone script, not part of the published package.
- Project now builds with a ``pyproject.toml`` (setuptools, src layout). The GUI is
  available via the ``gui`` extra.
