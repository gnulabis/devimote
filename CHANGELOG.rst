..
   SPDX-FileCopyrightText: 2020-2026 Dimitris Lampridis <dlampridis@gmail.com>
   SPDX-License-Identifier: CC0-1.0

=========
Changelog
=========

Unreleased
==========

Added
-----
- ``pydevialet_expert_nonpro``: the UDP communication code is now an installable,
  dependency-free Python library (PyPI distribution ``pydevialet-expert-nonpro``) that any
  application can reuse. Public API: ``DeviMoteBackEnd`` (alias ``DevialetExpertNonPro``).
- Unit tests covering the CRC-16/CCITT-FALSE checksum (incl. the canonical ``0x29B1`` check
  value), the dB volume encoding, and status-packet decoding — no amplifier required.
- Home Assistant custom component (``custom_components/devialet_expert_remote``), installable
  via HACS: exposes the amplifier as a ``media_player`` entity with power, mute, volume and
  source selection. Configured from the UI (config flow), polls every 30 seconds and refreshes
  after each command. Uses the ``pydevialet-expert-nonpro`` library. Requires Home Assistant
  2024.4.0 or later.
- ``deploy-ha-dev.sh``: copies the custom component to a Home Assistant host over SSH for
  development (target set via ``HA_SSH_TARGET`` in ``.env``).

Fixed
-----
- Source selection now sends the channel index as a big-endian float32, as the official app
  does. The previous encoding was wrong for the lowest channel indexes.
- The command packet counter is now 16 bits wide (bytes 2-3, with ``counter >> 1`` in bytes
  4-5), as seen in captures of the official app, and wraps at 65536. Previously only the
  low byte was written and the counter wrapped at 256.

Changed
-------
- The volume command value is encoded with ``struct.pack`` as a big-endian float32,
  replacing the hand-rolled conversion.
- Replaced the hand-rolled CRC-16/CCITT-FALSE with ``binascii.crc_hqx`` from the standard
  library (verified equivalent via the test vectors above).
- The Kivy GUI now lives in ``gui/devimote.py`` and imports the backend from the library
  instead of embedding it; it is a standalone script, not part of the published package.
- Project now builds with a ``pyproject.toml`` (setuptools, src layout). The GUI is
  available via the ``gui`` extra.
