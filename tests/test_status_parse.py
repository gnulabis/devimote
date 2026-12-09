# SPDX-FileCopyrightText: 2020 Dimitris Lampridis <dlampridis@gmail.com>
# SPDX-FileCopyrightText: 2026 Renaud Bruyeron <bruyeron@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

'''Status packet decoding tests against synthetic frames.'''

import socket

import pytest

from pydevialet_expert_nonpro import DeviMoteBackEnd
from pydevialet_expert_nonpro.backend import _crc16


def _build_status_packet(channels=None, power=True, muted=True, channel=2):
    '''Assemble a valid 512-byte status frame with a correct trailing CRC.'''
    channels = channels or {0: 'Phono', 2: 'Toslink'}
    packet = bytearray(512)

    packet[19:19 + len('TestAmp')] = b'TestAmp'

    # Every channel's enabled flag is read via int(chr(byte)), so all 15 must be ASCII digits.
    for i in range(15):
        packet[52 + i * 17] = ord('0')
    for idx, name in channels.items():
        packet[52 + idx * 17] = ord('1')
        packet[53 + idx * 17:53 + idx * 17 + 16] = name.encode('UTF-8').ljust(16)[:16]

    packet[307] = 0x80 if power else 0x00
    ch_byte = (channel << 2) & 0x3c
    if muted:
        ch_byte |= 0x02
    packet[308] = ch_byte
    packet[310] = 175  # raw 175 -> (175-195)/2 = -10 dB

    crc = _crc16(packet[:-2])
    packet[510] = (crc >> 8) & 0xff
    packet[511] = crc & 0xff
    return bytes(packet)


def test_decodes_all_fields(net):
    '''A well-formed frame decodes every status field correctly.'''
    net['recv'] = (_build_status_packet(), ('192.168.1.50', 45454))
    status = DeviMoteBackEnd().update()

    assert status['connected'] is True
    assert status['ip'] == '192.168.1.50'
    assert status['dev_name'].startswith('TestAmp')
    assert status['power'] is True
    assert status['muted'] is True
    assert status['channel'] == 2
    assert status['volume'] == 175
    assert status['crc_ok'] is True
    assert {i: n.strip() for i, n in status['ch_list'].items()} == {0: 'Phono', 2: 'Toslink'}


def test_ch_list_only_contains_enabled_channels(net):
    '''Only channels whose enabled flag is set appear in ch_list.'''
    net['recv'] = (_build_status_packet(channels={5: 'Optical'}), ('192.168.1.50', 45454))
    status = DeviMoteBackEnd().update()
    assert list(status['ch_list']) == [5]


def test_names_are_stripped_of_nul_padding(net):
    '''NUL padding is not part of the device and channel names.'''
    packet = bytearray(_build_status_packet(channels={2: 'USB\0\0\0\0\0\0\0\0\0\0\0\0\0'}))
    packet[-2:] = _crc16(packet[:-2]).to_bytes(2, 'big')
    net['recv'] = (bytes(packet), ('192.168.1.50', 45454))
    status = DeviMoteBackEnd().update()
    assert status['dev_name'] == 'TestAmp'
    assert status['ch_list'] == {2: 'USB'}


def _build_pro_status_packet(magic=b'Da'):
    '''Assemble a Pro status frame: 30 channel entries and no checksum.'''
    packet = bytearray(598)
    packet[0:2] = magic
    packet[19:26] = b'TestPro'
    for i in range(30):
        packet[52 + i * 17] = ord('0')
    for idx, name in {1: b'Optical 1', 14: b'Air', 29: b'Last'}.items():
        packet[52 + idx * 17] = ord('1')
        packet[53 + idx * 17:53 + idx * 17 + len(name)] = name
    packet[562] = 0xc1  # on, plus a bit of unknown meaning
    packet[563] = 0x80 | (14 << 2) | 0x02  # unknown bit, channel 14, muted
    packet[565] = 120
    return bytes(packet)


def test_decodes_pro_frame(net):
    '''A Pro frame is decoded with its own offsets, without needing a checksum.'''
    net['recv'] = (_build_pro_status_packet(), ('192.168.1.50', 45454))
    status = DeviMoteBackEnd().update()

    assert status['connected'] is True
    assert status['crc_ok'] is True
    assert status['dev_name'] == 'TestPro'
    assert status['ch_list'] == {1: 'Optical 1', 14: 'Air', 29: 'Last'}
    assert status['power'] is True
    assert status['muted'] is True
    assert status['channel'] == 14
    assert status['volume'] == 120


def test_pro_sized_packet_needs_status_header(net):
    '''A packet of the Pro length with a foreign header is ignored.'''
    net['recv'] = [(_build_pro_status_packet(magic=b'XX'), ('192.0.2.1', 45454))]
    assert DeviMoteBackEnd().update()['connected'] is False


def _corrupted_packet():
    '''A status frame whose checksum does not match.'''
    packet = bytearray(_build_status_packet())
    packet[511] ^= 0xFF
    return bytes(packet)


@pytest.mark.parametrize('packet', [b'', b'hello', _corrupted_packet()])
def test_invalid_packet_is_ignored(net, packet):
    '''Short or corrupted packets are not decoded.'''
    net['recv'] = [(packet, ('192.0.2.1', 45454))]
    status = DeviMoteBackEnd().update()
    assert status['connected'] is False
    assert status['ip'] is None


def test_valid_packet_after_invalid_ones(net):
    '''update() skips invalid packets and decodes the next valid one.'''
    net['recv'] = [
        (b'hello', ('192.0.2.1', 45454)),
        (_corrupted_packet(), ('192.0.2.2', 45454)),
        (_build_status_packet(), ('192.168.1.50', 45454)),
    ]
    status = DeviMoteBackEnd().update()
    assert status['connected'] is True
    assert status['ip'] == '192.168.1.50'


def test_configured_host_ignores_other_senders(net):
    '''With a host set, broadcasts from other amplifiers are skipped.'''
    packet = _build_status_packet()
    net['recv'] = [(packet, ('192.0.2.99', 45454)), (packet, ('192.0.2.10', 45454))]
    status = DeviMoteBackEnd(host='192.0.2.10').update()
    assert status['connected'] is True
    assert status['ip'] == '192.0.2.10'


def test_configured_host_never_adopts_another_sender(net):
    '''Commands keep going to the configured host if only another amplifier is heard.'''
    net['recv'] = [(_build_status_packet(), ('192.0.2.99', 45454))]
    amp = DeviMoteBackEnd(host='192.0.2.10')
    assert amp.update()['connected'] is False
    amp.toggle_mute()
    assert {addr[0] for _, addr in net['sent']} == {'192.0.2.10'}


def test_status_port_can_be_shared(net):
    '''The status socket allows other programs to listen on the same port.'''
    DeviMoteBackEnd().update()
    options = {opt for _, opt, _ in net['options']}
    assert socket.SO_REUSEADDR in options
    if hasattr(socket, 'SO_REUSEPORT'):
        assert socket.SO_REUSEPORT in options


def test_timeout_marks_disconnected(net):
    '''A receive timeout marks the device disconnected.'''
    net['recv'] = None  # fake socket raises socket.timeout
    status = DeviMoteBackEnd().update()
    assert status['connected'] is False
