<!--
SPDX-FileCopyrightText: 2026 Renaud Bruyeron <bruyeron@gmail.com>

SPDX-License-Identifier: CC0-1.0
-->

# DeviMote — project notes for Claude

## What this project is

An unofficial remote control for the Devialet Expert (non-Pro, i.e. before the Core Infinity board) amplifier, written in
Python. The amplifier communicates over UDP on the local network; no official API exists —
the protocol was reverse-engineered via Wireshark.

The repository contains:

- **`pydevialet_expert_nonpro`**: a dependency-free library implementing the UDP protocol. This is the published
  artifact (PyPI distribution `pydevialet-expert-nonpro`).
- **CLI** (`devialet`): status display and control via subcommands, installed with the `cli` extra.
- **Home Assistant custom component** (`custom_components/devialet_expert_remote`): `media_player` entity with volume,
  mute, power and source selection. Minimum HA 2024.4.0. Imports the library.
- **Kivy GUI** (`gui/devimote.py`): the original graphical interface, a standalone script that imports the library. Not
  part of the published package.

---

## Repository layout

```
src/pydevialet_expert_nonpro/
  __init__.py   Public API: DeviMoteBackEnd (alias DevialetExpertNonPro), __version__.
  backend.py    UDP communication layer. Standard library only.
  cli.py        Click-based CLI entry point (`devialet`).
custom_components/devialet_expert_remote/
  __init__.py     Integration setup/teardown (async_setup_entry, async_unload_entry).
  coordinator.py  DataUpdateCoordinator: polls amp every 30 s, runs commands via executor.
  config_flow.py  ConfigFlow: "Add Integration" UI in HA Settings.
  media_player.py MediaPlayerEntity: volume, mute, power, source selection.
  const.py        Domain, update interval, volume range constants.
  manifest.json   HA integration metadata; requires pydevialet-expert-nonpro.
  strings.json, translations/en.json  UI strings.
gui/
  devimote.py   Kivy GUI app.
  devimote.kv   Kivy declarative layout.
tests/          pytest suite (no amplifier needed).
wireshark/
  dec.lua       Wireshark dissector for DEC protocol.
  des.lua       Wireshark dissector for DES protocol.
pyproject.toml  Project metadata, extras, entry points.
.env.example    Documents supported environment variables.
deploy-ha-dev.sh  Deploys custom_components/ to HA over SSH.
hacs.json       HACS distribution metadata.
```

---

## Architecture

### Communication protocol (backend.py)

The amplifier broadcasts UDP status packets on port 45454 at ~10 Hz.
`DeviMoteBackEnd.update()` binds to that port (with `SO_REUSEADDR`), receives one packet
(2 s timeout), and parses it into `self.status`. All calls are blocking.

Commands are sent as 142-byte UDP packets to port 45455, repeated 4 times for
reliability. Packet framing:

| Bytes | Content |
|-------|---------|
| 0–1 | Header `0x44 0x72` |
| 2–3 | 16-bit big-endian packet counter, incremented per packet sent, wraps at 65536 |
| 4–5 | `packet_cnt >> 1`, 16-bit big-endian |
| 6 | Boolean argument (power, mute) |
| 7 | Opcode: `0x01` power, `0x04` volume, `0x05` source, `0x07` mute |
| 8–11 | Value argument as a big-endian float32 (volume in dB, source index) |
| 12–13 | CRC-16/CCITT-FALSE over bytes 0–11 |

The CRC is `binascii.crc_hqx(data, 0xFFFF)` — verified against the canonical check value
`0x29B1` for `123456789`.

Key status fields decoded from the 512-byte status packet:

| Field | Byte(s) | Notes |
|-------|---------|-------|
| `dev_name` | 19–50 | UTF-8 |
| `ch_list` | 52–306 | 15 × 17-byte entries: 1-byte ASCII enabled flag + 16-byte name |
| `power` | 307 bit 7 | `0x80` mask |
| `muted` | 308 bit 1 | `0x02` mask |
| `channel` | 308 bits 2–5 | `0x3c` mask, right-shifted 2 |
| `volume` | 310 | Raw byte; dB = `(raw - 195) / 2.0` |
| `crc_ok` | last 2 | CRC of the rest of the packet matches |

### Volume

`set_volume(db_value)` takes a float in dB, clamps it to `VOLUME_LIMIT = -10 dB`, and
rounds to the nearest 0.5 dB (the hardware resolution). The CLI rejects values above the
limit with an explicit error instead of relying on silent clamping.

### Source selection

`status['ch_list']` is a `dict[int, str]` mapping channel index → name, rebuilt on every
`update()` so it reflects the amp's current configuration. `set_output(index)` sends the
index as a float32. The CLI matches names by case-insensitive substring and errors on 0 or
more than 1 match.

### CLI packet counter state

Each CLI invocation is a fresh process. To keep the packet counter continuous, the CLI
persists it per amplifier IP in `state.json` under `click.get_app_dir('pydevialet-expert-nonpro')`.
The amp has been seen to accept a counter reset, so this is a safeguard; the file can be
deleted at any time. `devialet status` shows its path and the current counter.

---

## Home Assistant integration

| File | HA concept | Role |
|------|-----------|------|
| `__init__.py` | `ConfigEntry` / `async_setup_entry` | Creates coordinator, forwards to platforms |
| `coordinator.py` | `DataUpdateCoordinator` | Polls amp every 30 s via executor; command helpers also run via executor |
| `config_flow.py` | `ConfigFlow` | Validates host at setup time; prevents duplicate entries via unique ID |
| `media_player.py` | `CoordinatorEntity` + `MediaPlayerEntity` | Exposes state and controls; reads live data from coordinator |

HA's `volume_level` (0.0–1.0) maps linearly to −97.5..−10.0 dB
(`db = volume * 87.5 - 97.5`, constants in `const.py`).

The amp's status broadcasts on UDP 45454 must reach the HA host; across subnets this needs
a UDP broadcast relay.

The library is not on PyPI yet, so `manifest.json` requires it as a git URL pinned to an
upstream commit (`pydevialet-expert-nonpro @ git+https://github.com/gnulabis/devimote@<sha>`).
When the library changes upstream, update the pinned SHA. Once the library is published,
switch to a normal `pydevialet-expert-nonpro>=X.Y.Z` requirement.

---

## Development

Install everything (library in editable mode plus all extras):

```
uv sync --all-extras     # or: pip install -e ".[dev,cli,gui]"
```

| Extra | Purpose |
|-------|---------|
| `dev` | `pylint`, `pytest` |
| `cli` | `click`, `python-dotenv` for the `devialet` command |
| `gui` | `kivy[base]` for the Kivy GUI |

Use Python 3.12 for GUI work: Kivy 2.3.1 does not ship a compiled SDL2 window backend for
Python 3.13+. The library and CLI work on newer versions.

Run the checks that CI runs:

```
uv run python -m pytest
uv run python -m pylint src/pydevialet_expert_nonpro tests gui custom_components
uvx reuse lint
```

Use `python -m pytest` rather than `pytest` under `uv run`.

CI (`.github/workflows/pylint.yml`) runs pytest and pylint on Python 3.10–3.12;
`reuse.yml` checks REUSE compliance.

---

## Configuration (.env)

```
DEVIALET_IP=mydevialet-amp.home.arpa   # hostname or IP; optional, auto-discovered if unset
HA_SSH_TARGET=user@homeassistant.local # SSH target used by deploy-ha-dev.sh
```

If `DEVIALET_IP` is set and the discovered device IP doesn't match, the CLI prints a
warning to stderr but proceeds (the auto-discovered IP wins).

---

## Git

- `origin` is the fork (`brew-your-own/devimote`); `upstream` is `gnulabis/devimote`.
  Base feature branches on `upstream/main`.
- **Do not commit unless explicitly asked.** Make changes, then wait for the user to say "commit".

## Style and conventions

- **No comments** unless the why is non-obvious (e.g. the 4× retry in `_send_command`,
  the magic byte offsets in `update()`).
- Pylint score must stay at **10.00/10**. HA component files use
  `# pylint: disable/enable=import-error` blocks around HA imports (unavailable outside HA).
  `max-line-length = 120` is set in `pyproject.toml`.
- SPDX licence headers on all files (GPL-3.0-or-later for Python, CC0-1.0 for config, CI
  and docs); binary files get a `.license` sidecar. REUSE compliance is checked by CI.
- The library must stay standard-library only and free of Kivy, Click and HA imports.
- Add tests in `tests/` for protocol changes; they must not need a real amplifier.
- `gui/devimote.py` should not be modified unless the GUI behaviour needs to change;
  prefer adding features to the library or the CLI.
