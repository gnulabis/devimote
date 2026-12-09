# SPDX-FileCopyrightText: 2020-2026 Dimitris Lampridis <dlampridis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

'''UDP communication backend for Devialet Expert amplifiers.

The amplifier broadcasts status packets on UDP port 45454 and accepts 142-byte command
packets on UDP port 45455. The protocol has no official documentation; it was
reverse-engineered via Wireshark.
'''

import binascii
import socket
import struct
import time
from typing import Optional

# Pro status packets have more channel entries and no checksum.
_PRO_STATUS_LENGTH = 598
_PRO_CHANNELS = 30
_NONPRO_CHANNELS = 15
_STATUS_MAGIC = b'Da'


def _crc16(data: bytearray) -> int:
    '''CRC-16/CCITT-FALSE checksum over ``data``.'''
    return binascii.crc_hqx(data, 0xFFFF)


def _decode_name(field: bytes) -> str:
    '''Decode a fixed-size, NUL-padded name field of a status packet.'''
    return field.decode('UTF-8', errors='replace').rstrip('\0')


def _is_status_packet(data: bytes) -> bool:
    '''Whether ``data`` can be decoded as a status packet.

    Pro packets are recognised by their header and length. Any other packet must be long
    enough to decode and end in a matching checksum.
    '''
    if len(data) == _PRO_STATUS_LENGTH:
        return data.startswith(_STATUS_MAGIC)
    # 313 bytes: the fields up to the volume byte at offset 310, then the 2-byte CRC.
    return len(data) >= 313 and _crc16(data[:-2]) == struct.unpack('>H', data[-2:])[0]


class DeviMoteBackEnd:
    '''Control and status monitoring for a Devialet Expert amplifier.

    The class is pure standard library and free of any GUI/framework dependency, so
    it can be embedded in a CLI, a Kivy GUI, or a Home Assistant integration alike.
    All network calls are blocking; callers that need async behaviour should run them
    on a worker thread (e.g. Home Assistant's executor).
    '''

    UDP_PORT_STATUS = 45454
    UDP_PORT_CMD = 45455
    STATUS_TIMEOUT = 2.0  # seconds
    VOLUME_LIMIT = -10

    def __init__(self, host: Optional[str] = None) -> None:
        '''Create a backend, optionally targeting ``host`` (hostname or IP).

        When ``host`` is given, status broadcasts from any other sender are ignored, and
        commands go to ``host`` even before a status broadcast has been received. Without
        it, the first amplifier heard is used.
        '''
        self._configured_host = host
        self.status: dict = {}
        self.status['dev_name'] = 'Unknown'
        self.status['ip'] = None
        self.status['ch_list'] = {}
        self.status['power'] = False
        self.status['muted'] = False
        self.status['channel'] = 0
        self.status['volume'] = 0
        self.status['connected'] = False
        self.status['crc_ok'] = False
        self.packet_cnt = 0

    def _send_command(self, data: bytearray) -> None:
        '''Build and transmit a UDP command packet to the amplifier.

        The packet is framed with a ``0x44 0x72`` header and a CRC-16/CCITT-FALSE
        checksum over the first 12 bytes, then sent 4 times for reliability (UDP).

        Bytes 2-3 carry a 16-bit big-endian packet counter and bytes 4-5 a 16-bit
        command counter equal to ``packet_cnt >> 1`` (observed in captures of the
        official app, where the counter ran well past 255 without wrapping).
        '''
        ip = self.status.get('ip') or self._configured_host
        if not ip:
            return
        sock = socket.socket(socket.AF_INET,    # Internet
                             socket.SOCK_DGRAM)  # UDP
        data[0] = 0x44
        data[1] = 0x72
        for _ in range(4):
            data[2:4] = self.packet_cnt.to_bytes(2, 'big')
            data[4:6] = (self.packet_cnt >> 1).to_bytes(2, 'big')
            self.packet_cnt = (self.packet_cnt + 1) % 0x10000
            crc = _crc16(data[0:12])
            data[12] = (crc & 0xff00) >> 8
            data[13] = crc & 0x00ff
            sock.sendto(data, (ip, self.UDP_PORT_CMD))

    def toggle_power(self) -> None:
        '''Toggle the amplifier power (on / standby).'''
        data = bytearray(142)
        data[6] = int(not self.status['power'])
        data[7] = 0x01
        self._send_command(data)

    def toggle_mute(self) -> None:
        '''Toggle the mute state.'''
        data = bytearray(142)
        data[6] = int(not self.status['muted'])
        data[7] = 0x07
        self._send_command(data)

    def _send_value(self, opcode: int, value: float) -> None:
        '''Send command ``opcode`` with ``value`` as a big-endian float32 in bytes 8-11.'''
        data = bytearray(142)
        data[7] = opcode
        data[8:12] = struct.pack('>f', value)
        self._send_command(data)

    def set_volume(self, db_value: float) -> None:
        '''Set the volume to ``db_value`` dB.

        Values above ``VOLUME_LIMIT`` are clamped. The value is rounded to the nearest
        0.5 dB, which is the hardware resolution.
        '''
        db_value = min(db_value, self.VOLUME_LIMIT)
        self._send_value(0x04, round(db_value * 2) / 2)

    def set_output(self, output: int) -> None:
        '''Select the input source by channel index ``output``.'''
        self._send_value(0x05, output)

    def _receive_status(self) -> Optional[tuple]:
        '''Return (packet, sender address) of the next valid status broadcast.

        Anything else arriving on the status port is skipped, as are packets not sent by the
        configured host. Raises ``OSError`` if the port cannot be opened, for example when
        another program that does not share it is listening. Returns ``None`` if no valid packet arrives within
        ``STATUS_TIMEOUT``, or if the configured host cannot be resolved.
        '''
        wanted_ip = None
        if self._configured_host:
            try:
                wanted_ip = socket.gethostbyname(self._configured_host)
            except socket.gaierror:
                return None
        sock = socket.socket(socket.AF_INET,    # Internet
                             socket.SOCK_DGRAM)  # UDP
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # macOS and BSD only share a UDP port between sockets that all set SO_REUSEPORT
            if hasattr(socket, 'SO_REUSEPORT'):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.bind(('', self.UDP_PORT_STATUS))
            deadline = time.monotonic() + self.STATUS_TIMEOUT
            while (remaining := deadline - time.monotonic()) > 0:
                sock.settimeout(remaining)
                data, addr = sock.recvfrom(1024)  # larger than any status packet
                if wanted_ip in (None, addr[0]) and _is_status_packet(data):
                    return data, addr
        except socket.timeout:
            pass
        finally:
            sock.close()
        return None

    def update(self) -> dict:
        '''Receive one status broadcast and decode it into ``self.status``.

        Returns ``self.status``. If no valid packet arrives in time, marks the device
        disconnected and returns the (stale) status unchanged otherwise.
        '''
        received = self._receive_status()
        if received is None:
            self.status['connected'] = False
            return self.status
        data, addr = received
        self.status['connected'] = True
        self.status['ip'] = addr[0]
        # Magic byte offsets below are taken from the reverse-engineered status frame. The
        # fields after the channel list move with the number of 17-byte channel entries.
        channels = _PRO_CHANNELS if len(data) == _PRO_STATUS_LENGTH else _NONPRO_CHANNELS
        shift = (channels - _NONPRO_CHANNELS) * 17
        self.status['dev_name'] = _decode_name(data[19:50])
        self.status['ch_list'] = {}
        for i in range(channels):
            if data[52 + i * 17] == ord('1'):
                self.status['ch_list'][i] = _decode_name(data[53 + i * 17:52 + (i + 1) * 17])
        self.status['power'] = (data[307 + shift] & 0x80) != 0
        self.status['muted'] = (data[308 + shift] & 0x2) != 0
        self.status['channel'] = (data[308 + shift] & 0x3c) >> 2
        self.status['volume'] = data[310 + shift]
        self.status['crc_ok'] = True

        return self.status


# Cleaner public alias; the original name is kept for backward compatibility with the
# Kivy GUI and Home Assistant integration that already import DeviMoteBackEnd.
DevialetExpertNonPro = DeviMoteBackEnd
