"""Parser for Inkbird BLE advertisements.

This file is shamelessly copied from the following repository:
https://github.com/Ernst79/bleparser/blob/c42ae922e1abed2720c7fac993777e1bd59c0c93/package/bleparser/inkbird.py

MIT License applies.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import struct
import time
from dataclasses import dataclass, field
from enum import Enum, StrEnum, auto
from functools import lru_cache
from typing import TYPE_CHECKING, Any, ClassVar
from uuid import UUID

from bleak.exc import BleakCharacteristicNotFoundError, BleakError
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection
from bluetooth_data_tools import (
    monotonic_time_coarse,
    short_address,
)
from bluetooth_sensor_state_data import BluetoothData, SensorUpdate
from sensor_state_data import SensorLibrary, Units

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine, Iterable

    from bleak import BleakGATTCharacteristic, BLEDevice
    from habluetooth import BluetoothServiceInfoBleak


_LOGGER = logging.getLogger(__name__)


class Model(StrEnum):
    IBBQ_1 = "iBBQ-1"
    IBBQ_2 = "iBBQ-2"
    IBBQ_4 = "iBBQ-4"
    IBBQ_6 = "iBBQ-6"
    IBS_TH = "IBS-TH"
    IBS_TH2 = "IBS-TH2"
    IBS_P02B = "IBS-P02B"
    ITH_11_B = "ITH-11-B"
    ITH_13_B = "ITH-13-B"
    ITH_21_B = "ITH-21-B"
    GENERIC_18 = "Generic 18 byte model"
    IAM_T1 = "IAM-T1"
    IAM_T2 = "IAM-T2"
    IHT_2PB = "IHT-2PB"
    INT_11P_B = "INT-11P-B"
    INT_11I_B = "INT-11I-B"
    IDT_34C_B = "IDT-34c-B"


class ModelType(Enum):
    BBQ = auto()
    SENSOR = auto()


@dataclass(frozen=True)
class ModelInfo:
    """Model information."""

    name: str
    model_type: ModelType
    local_name: str | None
    message_length: int
    unpacker: Callable[[bytes], tuple[int, ...]]
    service_uuid: UUID | None
    characteristic_uuid: UUID | None
    notify_uuid: UUID | None
    use_local_name_for_device: bool
    parse_adv: bool
    # Commands written after subscribing to notifications to make a device
    # start streaming (each entry is ``(characteristic_uuid, payload)``). Most
    # notify models stream unprompted, so this defaults to empty.
    notify_init_writes: tuple[tuple[UUID, bytes], ...] = ()
    # Whether the device may be refreshed via a connectable GATT poll. Probe
    # thermometers like the IBS-P02B broadcast their full reading in the
    # advertisement and become unstable under active connections — the firmware
    # stops responding until the batteries are pulled — so polling is disabled
    # for them. The advertisement already carries every field a poll would read.
    # See https://github.com/Bluetooth-Devices/inkbird-ble/issues/116
    supports_polling: bool = True


INKBIRD_SERVICE_UUID = UUID("0000fff0-0000-1000-8000-00805f9b34fb")
EIGHTEEN_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID = UUID(
    "0000fff7-0000-1000-8000-00805f9b34fb"
)
NINE_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID = UUID("0000fff2-0000-1000-8000-00805f9b34fb")
IAM_T1_CHARACTERISTIC_UUID = UUID("0000fff4-0000-1000-8000-00805f9b34fb")

INKBIRD_UNPACK = struct.Struct("<hH").unpack

# IAM-T1 notify packet identifiers
IAM_T1_NOTIFY_DATA_PREFIX = b"\xaa\x01"
IAM_T1_NOTIFY_STATE_PREFIX = b"\xaa\x05"

# IAM-T1 notification packet lengths (header + payload).
IAM_T1_STATE_NOTIFY_LENGTH = 12
IAM_T1_DATA_NOTIFY_LENGTH = 16

# Advertisement message lengths (2-byte manufacturer id prefix + payload).
NINE_BYTE_MESSAGE_LENGTH = 9
SEVENTEEN_BYTE_MESSAGE_LENGTH = 17
EIGHTEEN_BYTE_MESSAGE_LENGTH = 18

# Minimum byte counts a connectable GATT poll read must return before it can be
# decoded. A truncated read (BLE flakiness, a short MTU) would otherwise raise
# struct.error / IndexError while slicing the payload. The nine-byte path
# unpacks payload[0:4]; the eighteen-byte path slices payload[5:9] and indexes
# payload[9]. See ``async_poll``.
NINE_BYTE_POLL_MIN_READ_LEN = 4
EIGHTEEN_BYTE_POLL_MIN_READ_LEN = 10

# Manufacturer-data IDs used to disambiguate models that advertise a generic
# or shared local name. These are the integer keys of the manufacturer_data
# dict (Bluetooth SIG company identifiers). Endianness only matters when the
# key is serialized to its 2-byte wire form, which the code does explicitly
# with int(...).to_bytes(2, "little").
GENERIC_18_MANUFACTURER_ID = 9289
IAM_T1_MANUFACTURER_ID = 12628
IAM_T2_MANUFACTURER_ID = 12884

# IAM-T2 advertises a payload whose MAC bytes start with 00:62.
IAM_T2_MAC_PREFIX = b"\x00\x62"

# IHT-2PB GATT support. This probe thermometer does not broadcast its readings;
# it streams them over notifications on ``fff0/ffe4`` once two activation
# commands are written. The protocol was verified against hardware (firmware
# VER1.2.0) with live GATT captures in
# https://github.com/Bluetooth-Devices/inkbird-ble/issues/222 (reference decoder
# at https://github.com/quittung/iht2pb).
IHT_2PB_SERVICE_UUID = UUID("0000ffe0-0000-1000-8000-00805f9b34fb")
IHT_2PB_NOTIFY_UUID = UUID("0000ffe4-0000-1000-8000-00805f9b34fb")
IHT_2PB_WRITE_UUID = UUID("0000ffe9-0000-1000-8000-00805f9b34fb")
IHT_2PB_INIT_WRITES = (
    (IHT_2PB_WRITE_UUID, b"\x55\xaa\x19\x01\x00\x19"),
    # The second write targets the notify characteristic itself; the device
    # rejects it ("does not allow writing") yet it is required to start the
    # temperature stream, so the write is best-effort (errors are swallowed).
    (IHT_2PB_NOTIFY_UUID, b"\x55\xaa\x1a\x01\x00\x1a"),
)
# A notification carries one or more frames back-to-back, each laid out as
# ``55 aa <command> <length> <payload...> <checksum>`` where <length> counts the
# payload bytes and <checksum> is ``sum(preceding bytes) & 0xFF``. Probe
# temperature frames use commands 0x02/0x04/0x06 (Celsius for probe 1/2/3); the
# payload is a signed 16-bit big-endian value in tenths of a degree Celsius.
IHT_2PB_FRAME_HEADER = b"\x55\xaa"
# Frame byte offsets relative to the header start.
IHT_2PB_HEADER_LEN = 2
IHT_2PB_CMD_OFFSET = 2
IHT_2PB_LEN_OFFSET = 3
IHT_2PB_PAYLOAD_OFFSET = 4
IHT_2PB_FRAME_MIN_LEN = 5  # header(2) + command(1) + length(1) + checksum(1)
IHT_2PB_PROBE_SELECTORS = {0x02: 1, 0x04: 2, 0x06: 3}
IHT_2PB_TEMP_PAYLOAD_LEN = 2
# Probe payload is a signed 16-bit big-endian value in tenths of a degree.
IHT_2PB_TEMP_UNPACK = struct.Struct(">h").unpack

# INT-11P-B GATT support. This connectable BBQ probe carries no readings in its
# advertisement; the values are read from the ``fff1`` characteristic on the
# ``fff0`` service. The byte layout was reverse-engineered by the community
# (https://github.com/Bluetooth-Devices/inkbird-ble/issues/41 and the linked
# Home Assistant forum thread) and is not yet verified against hardware here:
#   [0] header (0xAA)
#   [1] probe (internal) temperature, °C
#   [2] flags (bit 7 = probe charging)
#   [3] ambient temperature, °C (0 means "no ambient reading")
#   [4] probe battery: low 7 bits = percentage, bit 7 = flag
#   [5] case battery: bits 1-7 = percentage (>> 1), bit 0 = case charging
#   [6] unknown
INT_11P_B_DATA_CHARACTERISTIC_UUID = UUID("0000fff1-0000-1000-8000-00805f9b34fb")
INT_11P_B_MIN_READ_LEN = 6
INT_11P_B_PROBE_TEMP_INDEX = 1
INT_11P_B_AMBIENT_TEMP_INDEX = 3
INT_11P_B_PROBE_BATTERY_INDEX = 4
INT_11P_B_CASE_BATTERY_INDEX = 5
INT_11P_B_BATTERY_MASK = 0x7F

# INT-11I-B GATT support. Like the INT-11P-B this connectable probe carries no
# readings in its advertisement (only used for discovery); the values are read
# from two characteristics on the ``ff00`` service. The byte layout is taken
# directly from the working community ESPHome config posted on issue #238 (the
# in-band reference that lets us ship a verified scale rather than a guess.
# The ff01 temperature characteristic holds a little-endian uint16 of
# Fahrenheit hundredths; converting to Celsius subtracts 32 then scales by
# five-ninths. The standard 2a19 battery characteristic carries the base
# station percentage in byte zero and the probe percentage in byte one.
INT_11I_B_SERVICE_UUID = UUID("0000ff00-0000-1000-8000-00805f9b34fb")
INT_11I_B_TEMP_CHARACTERISTIC_UUID = UUID("0000ff01-0000-1000-8000-00805f9b34fb")
INT_11I_B_BATTERY_CHARACTERISTIC_UUID = UUID("00002a19-0000-1000-8000-00805f9b34fb")
INT_11I_B_TEMP_READ_LEN = 2
INT_11I_B_FULL_READ_LEN = 4
INT_11I_B_STATION_BATTERY_INDEX = 2
INT_11I_B_PROBE_BATTERY_INDEX = 3

# IDT-34c-B notify support. This 4-probe BBQ thermometer (a Tuya-based device,
# MAC prefix A4:C1:38) carries no readings in its advertisement — it only
# advertises its local name and the ff00 service UUID — so it must be matched
# by name (see ``NO_ADV_NOTIFY_NAMES``) and read over a GATT notify
# subscription. The ff01 characteristic broadcasts six probe fields
# at once as signed little-endian int16 Fahrenheit x 10, followed by a single
# trailing status byte (13 bytes total); 0x7FFE marks an unplugged probe. The
# standard 2a19 battery characteristic carries the battery percentage in byte
# zero.
#
# The wire format is confirmed by a live ff01 capture posted on issue #230
# (``6A 03 FE 7F FE 7F 87 03 FE 7F FE 7F 7F`` -> probe 1 = 87.4 F / 30.8 C,
# probe 4 = 90.3 F / 32.4 C, the rest unplugged) and matches the independent
# community reverse-engineering (the dpereowei/sciencemadness IDT-34c-B
# scripts, which decode the same field as ``(value - 320) / 18``,
# algebraically the same Fahrenheit x 10 -> Celsius conversion).
# See https://github.com/Bluetooth-Devices/inkbird-ble/issues/230
IDT_34C_B_SERVICE_UUID = UUID("0000ff00-0000-1000-8000-00805f9b34fb")
IDT_34C_B_NOTIFY_UUID = UUID("0000ff01-0000-1000-8000-00805f9b34fb")
IDT_34C_B_BATTERY_UUID = UUID("00002a19-0000-1000-8000-00805f9b34fb")
IDT_34C_B_NO_PROBE = 0x7FFE
IDT_34C_B_PROBE_COUNT = 4  # ff01 has 6 probe fields; 5 and 6 are unused
IDT_34C_B_DATA_LENGTH = 13  # 6 probe fields (12 bytes) + 1 trailing status byte
IDT_34C_B_COMMAND_UUID = UUID("0000ff02-0000-1000-8000-00805f9b34fb")  # commands
IDT_34C_B_COMMAND_LENGTH = 7  # opcode + arguments (padded to this)
IDT_34C_B_STATUS_UUID = UUID("0000ff03-0000-1000-8000-00805f9b34fb")
IDT_34C_B_STATUS_LOGGING_BIT = 42
IDT_34C_B_CMD_SET_ALARM = 0x01
IDT_34C_B_CMD_GET_ALARM = 0x02
IDT_34C_B_CMD_SET_UNIT = 0x03
IDT_34C_B_CMD_GET_UNIT = 0x04
IDT_34C_B_CMD_SET_BACKLIGHT_BRIGHTNESS = 0x05
IDT_34C_B_CMD_GET_BACKLIGHT_BRIGHTNESS = 0x06
IDT_34C_B_CMD_SET_BACKLIGHT_TIMEOUT = 0x07
IDT_34C_B_CMD_GET_BACKLIGHT_TIMEOUT = 0x08
IDT_34C_B_CMD_SET_CALIBRATION = 0x09
IDT_34C_B_CMD_GET_CALIBRATION = 0x0A
IDT_34C_B_CMD_SET_SOUND = 0x0B
IDT_34C_B_CMD_GET_SOUND = 0x0C
IDT_34C_B_CMD_STOP_ALARM = 0x0D
IDT_34C_B_CMD_GET_FIRMWARE = 0x0F
IDT_34C_B_CMD_SET_ALARM_REPEAT = 0x10
IDT_34C_B_CMD_GET_ALARM_REPEAT = 0x11
IDT_34C_B_CMD_TIME_SYNC = 0x19
IDT_34C_B_CMD_SET_PRE_ALARM = 0x23
IDT_34C_B_CMD_PRE_ALARM = 0x24
IDT_34C_B_CMD_SET_TIMER = 0x25
IDT_34C_B_CMD_GET_TIMER = 0x26
IDT_34C_B_CMD_CANCEL_TIMER = 0x27
IDT_34C_B_CMD_TIMER_CANCELLED = 0x28
IDT_34C_B_CMD_ACK_ALARM = 0x29
IDT_34C_B_CMD_CHALLENGE = 0xFB
IDT_34C_B_CMD_VERIFY = 0xFC
IDT_34C_B_CMD_PAIR = 0xFD
IDT_34C_B_UNIT_CELSIUS = 0x43
IDT_34C_B_UNIT_FAHRENHEIT = 0x46
IDT_34C_B_SOUND_ON = 0x5A
IDT_34C_B_SOUND_OFF = 0x11
IDT_34C_B_BACKLIGHT_BRIGHTNESS_MIN = 1  # 0 is refused
IDT_34C_B_BACKLIGHT_BRIGHTNESS_MAX = 99  # 100 is refused
IDT_34C_B_BACKLIGHT_TIMEOUT_MIN = 1  # seconds, 0 is ignored
IDT_34C_B_BACKLIGHT_TIMEOUT_MAX = 65535  # seconds
IDT_34C_B_BACKLIGHT_TIMEOUT_REPORT = struct.Struct("<BH")  # opcode, seconds
IDT_34C_B_ALARM_LOW = 0x01
IDT_34C_B_ALARM_HIGH = 0x10
IDT_34C_B_ALARM_REPORT = struct.Struct("<BBBhh")  # opcode, bit, mode, high, low
IDT_34C_B_ALARM_REPEAT = 0x01
IDT_34C_B_ALARM_ONCE = 0x11
IDT_34C_B_ALARM_REPEAT_MAX = 255  # minutes
IDT_34C_B_ALARM_REPEAT_REPORT = struct.Struct("<BBB")  # opcode, mode, minutes
IDT_34C_B_PRE_ALARM_MAX = 32767  # °F x 10
# opcode, probe bits, offset per probe (set with 23, reported with 24)
IDT_34C_B_PRE_ALARMS = struct.Struct(f"<BB{IDT_34C_B_PROBE_COUNT}H")
IDT_34C_B_ALL_PROBES = 0x3F
IDT_34C_B_CALIBRATION_MAX = 126  # °F x 10
IDT_34C_B_TIMER_COUNT_UP = 0x80
IDT_34C_B_TIMER_REPORT = struct.Struct("<BBII")  # opcode, bit, start, end
IDT_34C_B_VERIFY_POLY = 0xD5
IDT_34C_B_VERIFY_INIT = 0x00
IDT_34C_B_CHALLENGE_POLY = 0x9B
IDT_34C_B_CHALLENGE_INIT = 0xFF
IDT_34C_B_LOGIN_TIMEOUT = 5.0
IDT_34C_B_LOGIN_OK = bytes([0xFC, 0x00])
IDT_34C_B_REPORT = struct.Struct("<BB")  # opcode, value
IDT_34C_B_COMMAND_INTERVAL = 0.12
IDT_34C_B_STOP_ALARM_DELAY = 0.5
IDT_34C_B_PAIR_TIMEOUT = 30.0


class INKBIRDNotConnectedError(Exception):
    """Raised when a setting is changed while the device is not connected."""


@dataclass
class IDT34cBProbeAlarm:
    """A probe's alarm thresholds in °F; ``None`` means that side is off."""

    low: float | None = None
    high: float | None = None


@dataclass
class IDT34cBProbeTimer:
    """A probe timer running on the unit, as unix timestamps.

    A countdown ends at ``end``; a count-up timer counts from ``start``. The
    display only shows a timer icon for the probe.
    """

    start: int
    end: int
    count_up: bool = False


@dataclass
class IDT34cBSettings:
    """Settings an IDT-34c-B reports on its ff02 command channel."""

    display_unit: Units | None = None
    sound: bool | None = None
    backlight_brightness: int | None = None
    backlight_timeout: int | None = None
    firmware: str | None = None
    alarms: dict[int, IDT34cBProbeAlarm] = field(default_factory=dict)
    alarm_repeat: int | None = None
    pre_alarms: dict[int, float] = field(default_factory=dict)
    calibration: dict[int, float] = field(default_factory=dict)
    timers: dict[int, IDT34cBProbeTimer | None] = field(default_factory=dict)
    logging: bool | None = None

    def parse(self, data: bytes) -> bool:
        """Update from an ff02 report; return True if it was a settings report."""
        if len(data) < IDT_34C_B_REPORT.size:
            return False
        parsers: dict[int, Callable[[bytes], bool]] = {
            IDT_34C_B_CMD_SET_ALARM: self._parse_alarm,
            IDT_34C_B_CMD_GET_ALARM: self._parse_alarm,
            IDT_34C_B_CMD_SET_UNIT: self._parse_unit,
            IDT_34C_B_CMD_GET_UNIT: self._parse_unit,
            IDT_34C_B_CMD_SET_BACKLIGHT_BRIGHTNESS: self._parse_backlight_brightness,
            IDT_34C_B_CMD_GET_BACKLIGHT_BRIGHTNESS: self._parse_backlight_brightness,
            IDT_34C_B_CMD_SET_BACKLIGHT_TIMEOUT: self._parse_backlight_timeout,
            IDT_34C_B_CMD_GET_BACKLIGHT_TIMEOUT: self._parse_backlight_timeout,
            IDT_34C_B_CMD_SET_CALIBRATION: self._parse_calibration,
            IDT_34C_B_CMD_GET_CALIBRATION: self._parse_calibration,
            IDT_34C_B_CMD_SET_SOUND: self._parse_sound,
            IDT_34C_B_CMD_GET_SOUND: self._parse_sound,
            IDT_34C_B_CMD_GET_FIRMWARE: self._parse_firmware,
            IDT_34C_B_CMD_SET_ALARM_REPEAT: self._parse_alarm_repeat,
            IDT_34C_B_CMD_GET_ALARM_REPEAT: self._parse_alarm_repeat,
            IDT_34C_B_CMD_PRE_ALARM: self._parse_pre_alarms,
            IDT_34C_B_CMD_SET_TIMER: self._parse_timer,
            IDT_34C_B_CMD_GET_TIMER: self._parse_timer,
            IDT_34C_B_CMD_TIMER_CANCELLED: self._parse_timer,
        }
        parser = parsers.get(data[0])
        return parser is not None and parser(data)

    def _parse_alarm(self, data: bytes) -> bool:
        """Parse ``02 <probe bit> <mode> <high> <low>``, thresholds in °F x 10."""
        if len(data) < IDT_34C_B_ALARM_REPORT.size or data[1] == 0:
            return False
        _, _, mode, high, low = IDT_34C_B_ALARM_REPORT.unpack_from(data)
        self.alarms[data[1].bit_length()] = IDT34cBProbeAlarm(
            low=low / 10 if mode & IDT_34C_B_ALARM_LOW else None,
            high=high / 10 if mode & IDT_34C_B_ALARM_HIGH else None,
        )
        return True

    def _parse_unit(self, data: bytes) -> bool:
        self.display_unit = {
            IDT_34C_B_UNIT_CELSIUS: Units.TEMP_CELSIUS,
            IDT_34C_B_UNIT_FAHRENHEIT: Units.TEMP_FAHRENHEIT,
        }.get(data[1])
        return True

    def _parse_backlight_brightness(self, data: bytes) -> bool:
        if (
            not IDT_34C_B_BACKLIGHT_BRIGHTNESS_MIN
            <= data[1]
            <= IDT_34C_B_BACKLIGHT_BRIGHTNESS_MAX
        ):
            return False
        self.backlight_brightness = data[1]
        return True

    def _parse_backlight_timeout(self, data: bytes) -> bool:
        if len(data) < IDT_34C_B_BACKLIGHT_TIMEOUT_REPORT.size:
            return False
        _, seconds = IDT_34C_B_BACKLIGHT_TIMEOUT_REPORT.unpack_from(data)
        self.backlight_timeout = seconds
        return True

    def _parse_sound(self, data: bytes) -> bool:
        self.sound = {IDT_34C_B_SOUND_ON: True, IDT_34C_B_SOUND_OFF: False}.get(data[1])
        return True

    def _parse_firmware(self, data: bytes) -> bool:
        self.firmware = data[1:].rstrip(b"\x00").decode("ascii", "replace")
        return True

    def _parse_alarm_repeat(self, data: bytes) -> bool:
        if data[1] == IDT_34C_B_ALARM_ONCE:
            self.alarm_repeat = 0
        elif (
            data[1] == IDT_34C_B_ALARM_REPEAT
            and len(data) >= IDT_34C_B_ALARM_REPEAT_REPORT.size
        ):
            _, _, self.alarm_repeat = IDT_34C_B_ALARM_REPEAT_REPORT.unpack_from(data)
        else:
            return False
        return True

    def _parse_timer(self, data: bytes) -> bool:
        """Parse ``25``/``26 <bit> <start> <end>`` and ``28 <bit> 00`` (cancelled)."""
        opcode, value = data[0], data[1]
        probe = (value & ~IDT_34C_B_TIMER_COUNT_UP).bit_length()
        if probe == 0:
            return False
        if opcode == IDT_34C_B_CMD_TIMER_CANCELLED:
            self.timers[probe] = None
            return True
        if len(data) < IDT_34C_B_TIMER_REPORT.size:
            return False
        _, _, start, end = IDT_34C_B_TIMER_REPORT.unpack_from(data)
        self.timers[probe] = IDT34cBProbeTimer(
            start, end, count_up=bool(value & IDT_34C_B_TIMER_COUNT_UP)
        )
        return True

    def _parse_pre_alarms(self, data: bytes) -> bool:
        """Parse ``24 <probe bits> <LE16 per probe>``, offsets in °F x 10."""
        if len(data) < IDT_34C_B_PRE_ALARMS.size:
            return False
        _, bits, *offsets = IDT_34C_B_PRE_ALARMS.unpack_from(data)
        for probe, offset in enumerate(offsets, 1):
            if bits & (1 << (probe - 1)):
                self.pre_alarms[probe] = offset / 10
        return True

    def _parse_calibration(self, data: bytes) -> bool:
        """Parse ``0a <probe bits> <offset per probe>``, offsets in °F x 10."""
        for probe in range(1, IDT_34C_B_PROBE_COUNT + 1):
            if data[1] & (1 << (probe - 1)) and len(data) > (probe + 1):
                offset = struct.unpack_from("b", data, probe + 1)[0]
                self.calibration[probe] = offset / 10
        return True


def _crc8(data: bytes, poly: int, init: int) -> int:
    crc = init
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


def idt_34c_b_command(opcode: int, payload: bytes = b"") -> bytes:
    """Build a 7-byte IDT-34c-B ff02 command."""
    return bytes([opcode, *payload]).ljust(IDT_34C_B_COMMAND_LENGTH, b"\x00")


def _ms_now(now_ms: int | None) -> int:
    return int(time.time() * 1000) if now_ms is None else now_ms


def idt_34c_b_time_sync(now_ms: int | None = None) -> bytes:
    """Build the clock sync command: unix seconds LE32 + milliseconds LE16."""
    now = _ms_now(now_ms)
    return bytes([IDT_34C_B_CMD_TIME_SYNC]) + struct.pack(
        "<IH", now // 1000, now % 1000
    )


def idt_34c_b_verify_code(challenge: bytes, now_ms: int | None = None) -> bytes:
    """Answer an ``fb`` challenge with the ``fc`` verify command."""
    now = _ms_now(now_ms)
    head = struct.pack("<HI", now % 1000, now // 1000)
    buf = head + bytes(
        [
            _crc8(head, IDT_34C_B_VERIFY_POLY, IDT_34C_B_VERIFY_INIT),
            _crc8(challenge, IDT_34C_B_CHALLENGE_POLY, IDT_34C_B_CHALLENGE_INIT),
        ]
    )
    crc = _crc8(buf, IDT_34C_B_VERIFY_POLY, IDT_34C_B_VERIFY_INIT)
    return bytes([IDT_34C_B_CMD_VERIFY]) + head + bytes([crc])


MODEL_INFO = {
    Model.IBBQ_1: ModelInfo(
        name="iBBQ-1",
        model_type=ModelType.BBQ,
        local_name=None,
        message_length=12,
        unpacker=struct.Struct("<h").unpack,
        service_uuid=None,
        characteristic_uuid=None,
        notify_uuid=None,
        use_local_name_for_device=True,
        parse_adv=True,
    ),
    Model.IBBQ_2: ModelInfo(
        name="iBBQ-2",
        model_type=ModelType.BBQ,
        local_name=None,
        message_length=14,
        # Signed like the other BBQ models: an unsigned ``<HH`` turns a
        # legitimate sub-zero reading (e.g. -5.0C -> 0xFFCE) into ~6548C, the
        # same #155 wraparound family. Signed parsing keeps the 0xFFFF "no
        # probe" sentinel as -1, which BBQ_PROBE_NOT_CONNECTED still drops.
        unpacker=struct.Struct("<hh").unpack,
        service_uuid=None,
        characteristic_uuid=None,
        notify_uuid=None,
        use_local_name_for_device=True,
        parse_adv=True,
    ),
    Model.IBBQ_4: ModelInfo(
        name="iBBQ-4",
        model_type=ModelType.BBQ,
        local_name=None,
        message_length=18,
        unpacker=struct.Struct("<hhhh").unpack,
        service_uuid=None,
        characteristic_uuid=None,
        notify_uuid=None,
        use_local_name_for_device=True,
        parse_adv=True,
    ),
    Model.IBBQ_6: ModelInfo(
        name="iBBQ-6",
        model_type=ModelType.BBQ,
        local_name=None,
        message_length=22,
        unpacker=struct.Struct("<hhhhhh").unpack,
        service_uuid=None,
        characteristic_uuid=None,
        notify_uuid=None,
        use_local_name_for_device=True,
        parse_adv=True,
    ),
    Model.IBS_TH: ModelInfo(
        name="IBS-TH",
        model_type=ModelType.SENSOR,
        local_name="sps",
        message_length=9,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=NINE_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
    ),
    Model.IBS_TH2: ModelInfo(
        name="IBS-TH2/P01B",
        model_type=ModelType.SENSOR,
        local_name="tps",
        message_length=9,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=NINE_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
    ),
    Model.GENERIC_18: ModelInfo(
        name="Unknown 18-byte model",
        model_type=ModelType.SENSOR,
        local_name="unknown",
        message_length=18,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=EIGHTEEN_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
    ),
    Model.IBS_P02B: ModelInfo(
        name="IBS-P02B",
        model_type=ModelType.SENSOR,
        local_name="ibs-p02b",
        message_length=18,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=EIGHTEEN_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
        # Advertisement-only: connecting to poll this probe wedges its firmware
        # until a battery reset (#116). Every field is already in the broadcast.
        supports_polling=False,
    ),
    Model.ITH_11_B: ModelInfo(
        name="ITH-11-B",
        model_type=ModelType.SENSOR,
        local_name="ith-11-b",
        message_length=18,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=EIGHTEEN_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
    ),
    Model.ITH_13_B: ModelInfo(
        name="ITH-13-B",
        model_type=ModelType.SENSOR,
        local_name="ith-13-b",
        message_length=18,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=EIGHTEEN_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
    ),
    Model.ITH_21_B: ModelInfo(
        name="ITH-21-B",
        model_type=ModelType.SENSOR,
        local_name="ith-21-b",
        message_length=18,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=EIGHTEEN_BYTE_SENSOR_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
    ),
    Model.IAM_T1: ModelInfo(
        name="IAM-T1",
        model_type=ModelType.SENSOR,
        local_name="ink@iam-t1",
        message_length=17,
        unpacker=INKBIRD_UNPACK,
        service_uuid=UUID("0000ffe0-0000-1000-8000-00805f9b34fb"),
        characteristic_uuid=None,
        notify_uuid=UUID("0000ffe4-0000-1000-8000-00805f9b34fb"),
        use_local_name_for_device=False,
        parse_adv=False,
    ),
    Model.IAM_T2: ModelInfo(
        name="IAM-T2",
        model_type=ModelType.SENSOR,
        local_name="ink@iam-t2",
        message_length=17,
        unpacker=INKBIRD_UNPACK,
        service_uuid=None,
        characteristic_uuid=None,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=True,
    ),
    Model.IHT_2PB: ModelInfo(
        name="IHT-2PB",
        model_type=ModelType.SENSOR,
        local_name="ink@iht-2pb",
        # No usable advertisement payload — readings arrive over notifications.
        # message_length=0 keeps it out of the adv length / poll dispatch sets.
        message_length=0,
        unpacker=INKBIRD_UNPACK,
        service_uuid=IHT_2PB_SERVICE_UUID,
        characteristic_uuid=None,
        notify_uuid=IHT_2PB_NOTIFY_UUID,
        use_local_name_for_device=False,
        parse_adv=False,
        notify_init_writes=IHT_2PB_INIT_WRITES,
    ),
    Model.INT_11P_B: ModelInfo(
        name="INT-11P-B",
        model_type=ModelType.SENSOR,
        local_name="int-11p-b",
        # No usable advertisement payload — readings are read from the fff1
        # characteristic. message_length=0 keeps it out of the adv length /
        # passive dispatch sets; polling is enabled via GATT_POLL_MODELS.
        message_length=0,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INKBIRD_SERVICE_UUID,
        characteristic_uuid=INT_11P_B_DATA_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=False,
    ),
    Model.INT_11I_B: ModelInfo(
        name="INT-11I-B",
        model_type=ModelType.SENSOR,
        local_name="int-11i-b",
        # No usable advertisement payload — temperature and battery are read
        # from the ff01 / 2a19 characteristics. message_length=0 keeps it out
        # of the adv length / passive dispatch sets; polling is enabled via
        # GATT_POLL_MODELS.
        message_length=0,
        unpacker=INKBIRD_UNPACK,
        service_uuid=INT_11I_B_SERVICE_UUID,
        characteristic_uuid=INT_11I_B_TEMP_CHARACTERISTIC_UUID,
        notify_uuid=None,
        use_local_name_for_device=False,
        parse_adv=False,
    ),
    Model.IDT_34C_B: ModelInfo(
        name="IDT-34c-B",
        model_type=ModelType.SENSOR,
        local_name="idt-34c-b",
        # No usable advertisement payload — the probe temperatures arrive
        # over the ff01 notify characteristic. message_length=0 keeps it out of
        # the adv length / poll dispatch sets; it is matched by name via
        # NO_ADV_NOTIFY_NAMES before the manufacturer-data guard in
        # _start_update. The unpacker is unused (notify-only) but ModelInfo
        # requires one, so the shared placeholder is reused (cf. IHT-2PB).
        message_length=0,
        unpacker=INKBIRD_UNPACK,
        service_uuid=IDT_34C_B_SERVICE_UUID,
        characteristic_uuid=None,
        notify_uuid=IDT_34C_B_NOTIFY_UUID,
        use_local_name_for_device=False,
        parse_adv=False,
    ),
}

INKBIRD_NAMES = {
    dev_info.local_name: dev_type
    for dev_type, dev_info in MODEL_INFO.items()
    if dev_info.local_name is not None
}

BBQ_MODELS = {
    model_type
    for model_type, model_info in MODEL_INFO.items()
    if model_info.model_type is ModelType.BBQ
}
SENSOR_MSG_LENGTHS = {
    model_info.message_length
    for model_info in MODEL_INFO.values()
    if model_info.model_type is ModelType.SENSOR
}
NINE_BYTE_SENSOR_MODELS = {
    model_type
    for model_type, model_info in MODEL_INFO.items()
    if model_info.model_type is ModelType.SENSOR
    and model_info.message_length == NINE_BYTE_MESSAGE_LENGTH
}
EIGHTEEN_BYTE_SENSOR_MODELS = {
    model_type
    for model_type, model_info in MODEL_INFO.items()
    if model_info.model_type is ModelType.SENSOR
    and model_info.message_length == EIGHTEEN_BYTE_MESSAGE_LENGTH
}
SEVENTEEN_BYTE_SENSOR_MODELS = {
    model_type
    for model_type, model_info in MODEL_INFO.items()
    if model_info.model_type is ModelType.SENSOR
    and model_info.message_length == SEVENTEEN_BYTE_MESSAGE_LENGTH
    and model_info.parse_adv
}
SENSOR_MODELS = {
    *NINE_BYTE_SENSOR_MODELS,
    *EIGHTEEN_BYTE_SENSOR_MODELS,
    *SEVENTEEN_BYTE_SENSOR_MODELS,
}
BBQ_LENGTH_TO_TYPE = {
    model_info.message_length: model_type
    for model_type, model_info in MODEL_INFO.items()
    if model_info.model_type is ModelType.BBQ
}
NOTIFY_MODELS = {
    model_type
    for model_type, model_info in MODEL_INFO.items()
    if model_info.notify_uuid is not None
}
# Connectable probes whose readings are only available via a GATT read of a
# data characteristic (no usable advertisement payload). They are not in the
# length-based SENSOR_MODELS sets, but they must still be polled.
GATT_POLL_MODELS = {Model.INT_11P_B, Model.INT_11I_B}

# Notify-only models that advertise nothing but a local name (no manufacturer
# data), so they must be matched by name before the manufacturer-data guard in
# _start_update. Maps the exact lower-cased local name to its model.
NO_ADV_NOTIFY_NAMES = {
    MODEL_INFO[Model.IDT_34C_B].local_name: Model.IDT_34C_B,
}

MANUFACTURER_DATA_ID_EXCLUDES = {2}

MIN_POLL_INTERVAL = 330.0


async def async_connect_action(
    ble_device: BLEDevice,
    action: Callable[
        [BleakClientWithServiceCache], Coroutine[None, None, bytes | None]
    ],
) -> bytes | None:
    """Connect to the device and read the data characteristic."""
    for attempt in range(2):
        client = await establish_connection(
            BleakClientWithServiceCache,
            ble_device,
            ble_device.name or ble_device.address,
        )
        try:
            return await action(client)
        except BleakCharacteristicNotFoundError:
            if attempt == 0:
                await client.clear_cache()
                continue
            raise
        except BleakError:
            if attempt == 0:
                continue
            raise
        finally:
            await client.disconnect()
    msg = "unreachable"  # pragma: no cover
    raise AssertionError(msg)  # pragma: no cover


@lru_cache
def try_parse_model(value: str | Model | None) -> Model | None:
    """Try to parse the value into a model.

    Return None if parsing fails.
    """
    with contextlib.suppress(ValueError):
        return Model(value)  # type: ignore[arg-type]
    return None


# A BBQ probe that is not plugged in reports 0xFFFF. All BBQ models now use
# signed unpackers, so this surfaces as -1; the unsigned 65535 form is kept
# defensively in case a future model is added with an unsigned unpacker. Either
# way it means "no probe attached" and must be dropped rather than reported as
# a bogus 6553.5°C reading.
BBQ_PROBE_NOT_CONNECTED = frozenset((0xFFFF, -1))

# The IBS-P01B advertises under the same ``tps`` name as the IBS-TH2, but it
# has no humidity sensor. Instead it sends 0x0000 (older firmware) or 0xFFFF
# (firmware 2.3.0) in the humidity field. Neither value means the packet is
# corrupt, so they must not trigger the corrupt-packet check below.
HUMIDITY_SENSOR_NOT_FITTED = frozenset((0, 0xFFFF))

# Inkbird hygrometers occasionally emit a corrupt advertisement where the
# unsigned humidity field is garbage (e.g. 0xFFFF -> 6553.5%) and the
# temperature reads 0. Relative humidity cannot exceed 100%, so a reading
# above this is treated as a corrupt packet and dropped rather than polluting
# the sensor history. See https://github.com/Bluetooth-Devices/inkbird-ble/issues/141
MAX_PLAUSIBLE_HUMIDITY = 100.0

# Companion plausibility ceiling for ambient/indoor-air decoders (currently
# the IAM-T1 notify path). That protocol encodes temperature as an unsigned
# 16-bit value plus a separate sign nibble, so a garbage ``0xFFFF`` field with
# ``sign == 0`` decodes to 6553.5 °C — the same wraparound shape as the
# #155 / #188 / #193 advertisement family, which the signed advertisement
# parsers now block at the source. Notify cannot switch to signed parsing
# without breaking the sign-nibble protocol, so the guard runs here instead:
# any decoded reading whose absolute value exceeds this ceiling marks a
# corrupt packet and is dropped. The ceiling matches the invariant the
# temperature boundary-net test enforces against the advertisement parsers
# (see ``test_adv_temperature_boundary_invariant``).
#
# NOT valid for BBQ probe decoders (iBBQ-1/2/4/6), which spec up to ~300 °C
# and would need their own higher ceiling (e.g.
# ``MAX_PLAUSIBLE_PROBE_TEMPERATURE_CELSIUS``) if a real corruption case ever
# appears there. Today the ADV BBQ decoders are already signed, so applying
# this guard to them would be dead defensive code.
MAX_PLAUSIBLE_AMBIENT_TEMPERATURE_CELSIUS = 200.0

# Battery percentages above 100 are physically impossible. The advertisement
# (9/18-byte) and INT-11P-B poll decoders read battery from a single raw byte,
# so a garbage 0xFF surfaces as 255% (or 127% after the INT-11P-B mask/shift).
# Same shape as the humidity #141 / temperature #155 family: a corrupt field
# marks a corrupt packet, so the whole reading is dropped.
MAX_PLAUSIBLE_BATTERY_PERCENTAGE = 100

# CO2 and atmospheric pressure ceilings for the IAM-T1 notify packet. Both
# fields are decoded as unsigned 16-bit values from raw bytes (data[9:11] and
# data[11:13] respectively); a garbage ``0xFFFF`` field surfaces as 65535 ppm
# or 65535 hPa, the same corrupt-byte shape as the #141 humidity and #155
# temperature families. The ceilings are deliberately lenient — far above any
# real-world reading the sensor can produce — so the guard only catches the
# obvious wraparound, not edge readings near the sensor's range. Indoor-air
# CO2 sensors typically max out around 5000-10000 ppm; industrial range tops
# out near 40000 ppm. Atmospheric pressure ranges from ~870 hPa (cyclone) to
# ~1085 hPa (high-pressure system); 1200 hPa is a generous ceiling. On any
# implausible value the whole packet is dropped rather than publishing a
# bogus reading alongside potentially-corrupt temperature/humidity fields.
MAX_PLAUSIBLE_CO2_PPM = 40000
MAX_PLAUSIBLE_PRESSURE_HPA = 1200


def convert_temperature(temp: float) -> float:
    """Temperature converter.

    Signed BBQ probes can legitimately read below 0°C (e.g. an ambient probe
    in a freezer or a cold smoker). Disconnected probes are dropped upstream
    via ``BBQ_PROBE_NOT_CONNECTED``, so no clamping is needed here — clamping
    sub-zero readings to 0 would corrupt valid data.
    """
    return temp / 10.0


def is_bbq(lower_name: str) -> bool:
    """Check if the device is a BBQ sensor."""
    return bool("xbbq" in lower_name or "ibbq" in lower_name)


class INKBIRDBluetoothDeviceData(BluetoothData):
    """Date update for INKBIRD Bluetooth devices."""

    def __init__(
        self,
        device_type: Model | str | None = None,
        device_data: dict[str, Any] | None = None,
        update_callback: Callable[[SensorUpdate], None] | None = None,
        device_data_changed_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        """Initialize the class."""
        super().__init__()
        self._device_type = try_parse_model(device_type)
        # Last time we got a full update from ADV data
        self._last_full_update = 0.0
        self._notify_task: asyncio.Task[None] | None = None
        self._idt_34c_b_client: BleakClientWithServiceCache | None = None
        self._idt_34c_b_pending: dict[int, asyncio.Future[bytes]] = {}
        self._idt_34c_b_logging: bool | None = None
        self._idt_34c_b_pair_requested = False
        self._idt_34c_b_pairing_required = False
        self._idt_34c_b_settings = IDT34cBSettings()
        self._idt_34c_b_settings_callbacks: list[Callable[[], None]] = []
        self._idt_34c_b_write_lock = asyncio.Lock()
        self._running = True
        self._device_data = device_data.copy() if device_data else {}
        self._update_callback = update_callback
        self._device_data_changed_callback = device_data_changed_callback

    @property
    def uses_notify(self) -> bool:
        """Return True if the device uses notifications."""
        return self._device_type in NOTIFY_MODELS

    async def async_start(
        self, service_info: BluetoothServiceInfoBleak, ble_device: BLEDevice
    ) -> None:
        """Start the device."""
        self._set_name_and_manufacturer(service_info)
        if TYPE_CHECKING:
            assert self._device_type is not None
        self._running = True
        if self._device_type not in NOTIFY_MODELS:
            return
        self._notify_task = asyncio.create_task(self._async_start_notify(ble_device))

    async def async_stop(self) -> None:
        """Stop the device."""
        self._running = False
        if self._notify_task:
            self._notify_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._notify_task
            self._notify_task = None

    async def _async_start_notify(self, ble_device: BLEDevice) -> None:
        """Start the notification loop."""
        while self._running:
            _LOGGER.debug("Starting notification for %s", self.name)
            try:
                await async_connect_action(ble_device, self._async_notify_action)
            except (BleakError, TimeoutError) as err:
                _LOGGER.debug("Error starting notification: %s", str(err) or type(err))
            _LOGGER.debug("Notification loop for %s finished", self.name)
            # Wait for 5 seconds before trying again
            # This is needed to avoid a busy loop if the device is not
            # available
            await asyncio.sleep(5)

    async def _async_notify_action(self, client: BleakClientWithServiceCache) -> None:
        if TYPE_CHECKING:
            assert self._device_type is not None
        dev_info = MODEL_INFO[self._device_type]
        notify_uuid = dev_info.notify_uuid
        loop = asyncio.get_running_loop()
        disconnect_future = loop.create_future()

        def _resolve_disconnect_callback(_: BleakClientWithServiceCache) -> None:
            if not disconnect_future.done():
                disconnect_future.set_result(None)

        client.set_disconnected_callback(_resolve_disconnect_callback)
        if self._device_type is Model.IDT_34C_B:
            # Read battery before subscribing so the value is stored and
            # included in the very first temperature SensorUpdate.
            try:
                bat_data = await client.read_gatt_char(IDT_34C_B_BATTERY_UUID)
                if not bat_data:
                    _LOGGER.debug("IDT-34c-B battery read returned no data")
                else:
                    bat = int(bat_data[0])
                    # Guard the raw 2a19 byte like every other battery path
                    # (the #216 boundary-net family): a corrupt/short read or a
                    # disconnect-glitch first byte (e.g. 0xFF -> 255%) must not
                    # publish an impossible battery percentage. Mirrors the
                    # INT-11I-B 2a19 GATT read (#239).
                    if self._is_battery_plausible(bat):
                        self.update_predefined_sensor(
                            SensorLibrary.BATTERY__PERCENTAGE, bat
                        )
                    else:
                        # Log the rejected value so a device persistently
                        # reporting a bad battery byte leaves a diagnostic
                        # trail, matching the empty-read / read-failure
                        # branches above and below.
                        _LOGGER.debug(
                            "IDT-34c-B battery read implausible (%d%%), dropped",
                            bat,
                        )
            except (BleakError, TimeoutError) as err:
                # Best-effort, supplementary read: it runs before start_notify,
                # so no failure here may prevent the primary temperature notify
                # subscription. TimeoutError covers a non-BleakError backend
                # timeout (asyncio.TimeoutError is an alias since 3.11).
                _LOGGER.debug("IDT-34c-B battery read failed: %s", err)
        await client.start_notify(notify_uuid, self._notify_callback)
        if self._device_type is Model.IDT_34C_B:
            await self._async_idt_34c_b_start_session(client)
        for char_uuid, payload in dev_info.notify_init_writes:
            # Some devices (e.g. IHT-2PB) only start streaming after an
            # activation command is written. These writes are best-effort:
            # at least one known device rejects the write yet still begins
            # notifying, so a write error must not abort the session.
            with contextlib.suppress(BleakError):
                await client.write_gatt_char(char_uuid, payload, response=False)
        try:
            await disconnect_future  # wait for disconnect
        finally:
            self._idt_34c_b_end_session(client)

    async def _async_idt_34c_b_start_session(
        self, client: BleakClientWithServiceCache
    ) -> None:
        """Log in (or pair), then make settings available and query them."""
        if self._idt_34c_b_pair_requested:
            authorised = await self._async_idt_34c_b_pair(client)
        else:
            authorised = await self._async_idt_34c_b_login(client)
        if not authorised:
            return
        self._idt_34c_b_pair_requested = False
        self._idt_34c_b_pairing_required = False
        self._idt_34c_b_client = client
        self._async_idt_34c_b_settings_changed()
        with contextlib.suppress(BleakError):
            await client.start_notify(IDT_34C_B_STATUS_UUID, self._idt_34c_b_on_status)
        if self._idt_34c_b_logging is not None:
            with contextlib.suppress(BleakError, INKBIRDNotConnectedError):
                await self._async_idt_34c_b_write(
                    idt_34c_b_time_sync(None if self._idt_34c_b_logging else 0)
                )
        await self._async_idt_34c_b_query_settings()

    def _idt_34c_b_end_session(self, client: BleakClientWithServiceCache) -> None:
        if self._idt_34c_b_client is client:
            self._idt_34c_b_client = None
            self._async_idt_34c_b_settings_changed()

    async def _async_idt_34c_b_login(self, client: BleakClientWithServiceCache) -> bool:
        """Authenticate an IDT-34c-B session on its ff02 command channel.

        Without this the unit never streams ff01 and drops the link after a
        minute or two. The handshake: request a challenge with ``fb``, answer
        it with ``fc`` + a time-derived code, and the unit acknowledges with
        ``fc 00``. A unit that ignores the answer needs pairing first.
        """
        try:
            await client.start_notify(
                IDT_34C_B_COMMAND_UUID, self._idt_34c_b_on_command
            )
            challenge = await self._async_idt_34c_b_request(
                client,
                idt_34c_b_command(IDT_34C_B_CMD_CHALLENGE),
                IDT_34C_B_CMD_CHALLENGE,
            )
        except (BleakError, TimeoutError) as err:
            _LOGGER.debug("IDT-34c-B login failed: %s", err)
            return False
        try:
            reply = await self._async_idt_34c_b_request(
                client, idt_34c_b_verify_code(challenge[1:]), IDT_34C_B_CMD_VERIFY
            )
        except TimeoutError:
            reply = b""
        except BleakError as err:
            _LOGGER.debug("IDT-34c-B login failed: %s", err)
            return False
        if reply != IDT_34C_B_LOGIN_OK:
            _LOGGER.debug("IDT-34c-B login refused: %s", reply.hex())
            self._idt_34c_b_pairing_required = True
            self._async_idt_34c_b_settings_changed()
            return False
        _LOGGER.debug("IDT-34c-B login succeeded")
        return True

    async def _async_idt_34c_b_pair(self, client: BleakClientWithServiceCache) -> bool:
        """Pair on ff02: send ``fd`` and wait for the power-button press.

        The BL indicator blinks until the button is pressed, then the unit
        answers a bare ``fd`` and streams without a login.
        """
        _LOGGER.debug("IDT-34c-B pairing: press the power button")
        try:
            await client.start_notify(
                IDT_34C_B_COMMAND_UUID, self._idt_34c_b_on_command
            )
            reply = await self._async_idt_34c_b_request(
                client,
                idt_34c_b_command(IDT_34C_B_CMD_PAIR),
                IDT_34C_B_CMD_PAIR,
                IDT_34C_B_PAIR_TIMEOUT,
            )
        except (BleakError, TimeoutError) as err:
            _LOGGER.debug("IDT-34c-B pairing failed: %s", err)
            return False
        _LOGGER.debug("IDT-34c-B pairing reply: %s", reply.hex())
        return reply == bytes([IDT_34C_B_CMD_PAIR])

    async def _async_idt_34c_b_request(
        self,
        client: BleakClientWithServiceCache,
        payload: bytes,
        reply: int,
        timeout: float | None = None,
    ) -> bytes:
        """Write an ff02 command and wait for the reply with opcode ``reply``."""
        future: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self._idt_34c_b_pending[reply] = future
        try:
            await client.write_gatt_char(IDT_34C_B_COMMAND_UUID, payload)
            async with asyncio.timeout(
                IDT_34C_B_LOGIN_TIMEOUT if timeout is None else timeout
            ):
                return await future
        finally:
            self._idt_34c_b_pending.pop(reply, None)

    def _idt_34c_b_on_status(self, _: BleakGATTCharacteristic, data: bytearray) -> None:
        """Handle an ff03 status notification (little-endian bit field)."""
        status = int.from_bytes(data, "little")
        logging = bool((status >> IDT_34C_B_STATUS_LOGGING_BIT) & 1)
        if self._idt_34c_b_settings.logging is not logging:
            self._idt_34c_b_settings.logging = logging
            self._async_idt_34c_b_settings_changed()

    def _idt_34c_b_on_command(
        self, _: BleakGATTCharacteristic, data: bytearray
    ) -> None:
        """Handle an ff02 notification: login replies and settings reports."""
        _LOGGER.debug("IDT-34c-B ff02: %s", bytes(data).hex())
        if not data:
            return
        opcode = data[0]
        if (future := self._idt_34c_b_pending.get(opcode)) and not future.done():
            future.set_result(bytes(data))
        if self._idt_34c_b_settings.parse(bytes(data)):
            self._async_idt_34c_b_settings_changed()

    async def _async_idt_34c_b_query_settings(self) -> None:
        """Ask the unit to report its settings."""
        queries: list[bytes] = [
            idt_34c_b_command(IDT_34C_B_CMD_GET_UNIT),
            idt_34c_b_command(IDT_34C_B_CMD_GET_SOUND),
            idt_34c_b_command(IDT_34C_B_CMD_GET_BACKLIGHT_BRIGHTNESS),
            idt_34c_b_command(IDT_34C_B_CMD_GET_BACKLIGHT_TIMEOUT),
            idt_34c_b_command(IDT_34C_B_CMD_GET_FIRMWARE),
            *(
                idt_34c_b_command(IDT_34C_B_CMD_GET_ALARM, bytes([1 << (probe - 1)]))
                for probe in range(1, IDT_34C_B_PROBE_COUNT + 1)
            ),
            idt_34c_b_command(IDT_34C_B_CMD_GET_ALARM_REPEAT),
            idt_34c_b_command(
                IDT_34C_B_CMD_GET_CALIBRATION, bytes([(1 << IDT_34C_B_PROBE_COUNT) - 1])
            ),
            idt_34c_b_command(IDT_34C_B_CMD_PRE_ALARM),
        ]
        for payload in queries:
            try:
                await self._async_idt_34c_b_write(payload)
            except (BleakError, INKBIRDNotConnectedError) as err:
                _LOGGER.debug("IDT-34c-B settings query failed: %s", err)
                return

    async def _async_idt_34c_b_write(self, payload: bytes) -> None:
        if self._device_type is not Model.IDT_34C_B:
            msg = f"Settings are not supported for {self._device_type}"
            raise ValueError(msg)
        if (client := self._idt_34c_b_client) is None:
            msg = f"{self.name} is not connected"
            raise INKBIRDNotConnectedError(msg)
        async with self._idt_34c_b_write_lock:
            _LOGGER.debug("IDT-34c-B ff02 <- %s", payload.hex())
            await client.write_gatt_char(IDT_34C_B_COMMAND_UUID, payload)
            # The unit drops commands sent in a burst.
            await asyncio.sleep(IDT_34C_B_COMMAND_INTERVAL)

    def _async_idt_34c_b_settings_changed(self) -> None:
        for callback in list(self._idt_34c_b_settings_callbacks):
            callback()

    @property
    def settings_available(self) -> bool:
        """Return True if the device is connected and accepts settings."""
        return self._idt_34c_b_client is not None

    @property
    def settings(self) -> IDT34cBSettings:
        """Return the last settings reported by an IDT-34c-B."""
        return self._idt_34c_b_settings

    def subscribe_settings(self, callback: Callable[[], None]) -> Callable[[], None]:
        """Call ``callback`` when settings or their availability change."""
        self._idt_34c_b_settings_callbacks.append(callback)
        return lambda: self._idt_34c_b_settings_callbacks.remove(callback)

    async def async_set_display_unit(self, unit: Units) -> None:
        """Set the unit shown on the display. Readings are unaffected."""
        code = {
            Units.TEMP_CELSIUS: IDT_34C_B_UNIT_CELSIUS,
            Units.TEMP_FAHRENHEIT: IDT_34C_B_UNIT_FAHRENHEIT,
        }[unit]
        await self._async_idt_34c_b_write(
            idt_34c_b_command(IDT_34C_B_CMD_SET_UNIT, bytes([code]))
        )

    async def async_set_sound(self, enabled: bool) -> None:
        """Turn the buzzer on or off."""
        code = IDT_34C_B_SOUND_ON if enabled else IDT_34C_B_SOUND_OFF
        await self._async_idt_34c_b_write(
            idt_34c_b_command(IDT_34C_B_CMD_SET_SOUND, bytes([code]))
        )

    async def async_set_backlight_brightness(self, level: int) -> None:
        """Set the raw backlight brightness level (1-99)."""
        if (
            not IDT_34C_B_BACKLIGHT_BRIGHTNESS_MIN
            <= level
            <= IDT_34C_B_BACKLIGHT_BRIGHTNESS_MAX
        ):
            msg = (
                f"Brightness must be {IDT_34C_B_BACKLIGHT_BRIGHTNESS_MIN}-"
                f"{IDT_34C_B_BACKLIGHT_BRIGHTNESS_MAX}, got {level}"
            )
            raise ValueError(msg)
        await self._async_idt_34c_b_write(
            idt_34c_b_command(IDT_34C_B_CMD_SET_BACKLIGHT_BRIGHTNESS, bytes([level]))
        )

    async def async_set_backlight_timeout(self, seconds: int) -> None:
        """Set how long the display stays lit after a button press."""
        if (
            not IDT_34C_B_BACKLIGHT_TIMEOUT_MIN
            <= seconds
            <= IDT_34C_B_BACKLIGHT_TIMEOUT_MAX
        ):
            msg = (
                f"Backlight timeout must be {IDT_34C_B_BACKLIGHT_TIMEOUT_MIN}-"
                f"{IDT_34C_B_BACKLIGHT_TIMEOUT_MAX} s, got {seconds}"
            )
            raise ValueError(msg)
        await self._async_idt_34c_b_write(
            idt_34c_b_command(
                IDT_34C_B_CMD_SET_BACKLIGHT_TIMEOUT, struct.pack("<H", seconds)
            )
        )

    async def async_set_probe_alarm(
        self, probe: int, low: float | None, high: float | None
    ) -> None:
        """Set a probe's low/high alarm in °F; ``None`` disables that side."""
        if not 1 <= probe <= IDT_34C_B_PROBE_COUNT:
            msg = f"Probe must be 1-{IDT_34C_B_PROBE_COUNT}, got {probe}"
            raise ValueError(msg)
        mode = (IDT_34C_B_ALARM_LOW if low is not None else 0) | (
            IDT_34C_B_ALARM_HIGH if high is not None else 0
        )
        payload = struct.pack(
            "<BBBhhBB",
            IDT_34C_B_CMD_SET_ALARM,
            1 << (probe - 1),
            mode,
            round(high * 10) if high is not None else 0,
            round(low * 10) if low is not None else 0,
            0,  # preset ("doneness") index, unused
            0,  # food icon, unused
        )
        await self._async_idt_34c_b_write(payload)
        self._idt_34c_b_settings.alarms[probe] = IDT34cBProbeAlarm(low, high)
        self._async_idt_34c_b_settings_changed()

    async def async_set_alarm_repeat(self, minutes: int) -> None:
        """Repeat sounding alarms every ``minutes``; 0 sounds them once."""
        if not 0 <= minutes <= IDT_34C_B_ALARM_REPEAT_MAX:
            msg = f"Alarm repeat must be 0-{IDT_34C_B_ALARM_REPEAT_MAX}, got {minutes}"
            raise ValueError(msg)
        args = (
            bytes([IDT_34C_B_ALARM_REPEAT, minutes])
            if minutes
            else bytes([IDT_34C_B_ALARM_ONCE])
        )
        await self._async_idt_34c_b_write(
            idt_34c_b_command(IDT_34C_B_CMD_SET_ALARM_REPEAT, args)
        )

    async def async_set_probe_pre_alarm(self, probe: int, offset: float) -> None:
        """Warn ``offset`` °F before a probe reaches its high alarm; 0 is off."""
        if not 1 <= probe <= IDT_34C_B_PROBE_COUNT:
            msg = f"Probe must be 1-{IDT_34C_B_PROBE_COUNT}, got {probe}"
            raise ValueError(msg)
        raw = round(offset * 10)
        if not 0 <= raw <= IDT_34C_B_PRE_ALARM_MAX:
            msg = f"Pre-alarm must be 0-{IDT_34C_B_PRE_ALARM_MAX / 10} °F, got {offset}"
            raise ValueError(msg)
        offsets = [0] * IDT_34C_B_PROBE_COUNT
        offsets[probe - 1] = raw
        await self._async_idt_34c_b_write(
            IDT_34C_B_PRE_ALARMS.pack(
                IDT_34C_B_CMD_SET_PRE_ALARM, 1 << (probe - 1), *offsets
            )
        )

    async def async_stop_alarm(self, probes: Iterable[int] | None = None) -> None:
        """Silence sounding alarms.

        ``probes`` selects which probes' alarms to silence; all of them by
        default. The probe mask uses the same bits as the alarm commands;
        single-probe masks were verified on a real unit to silence only that
        probe.
        """
        if probes is None:
            mask = IDT_34C_B_ALL_PROBES
        else:
            mask = 0
            for probe in probes:
                if not 1 <= probe <= IDT_34C_B_PROBE_COUNT:
                    msg = f"Probe must be 1-{IDT_34C_B_PROBE_COUNT}, got {probe}"
                    raise ValueError(msg)
                mask |= 1 << (probe - 1)
            if not mask:
                msg = "Probe list is empty"
                raise ValueError(msg)
        await self._async_idt_34c_b_write(
            idt_34c_b_command(IDT_34C_B_CMD_STOP_ALARM, bytes([mask]))
        )
        await asyncio.sleep(IDT_34C_B_STOP_ALARM_DELAY)
        await self._async_idt_34c_b_write(
            idt_34c_b_command(IDT_34C_B_CMD_ACK_ALARM, bytes([mask]))
        )

    async def async_set_probe_calibration(self, probe: int, offset: float) -> None:
        """Set a probe's calibration offset in °F (±12.6), added to its readings."""
        if not 1 <= probe <= IDT_34C_B_PROBE_COUNT:
            msg = f"Probe must be 1-{IDT_34C_B_PROBE_COUNT}, got {probe}"
            raise ValueError(msg)
        raw = round(offset * 10)
        if abs(raw) > IDT_34C_B_CALIBRATION_MAX:
            msg = (
                f"Calibration must be within ±{IDT_34C_B_CALIBRATION_MAX / 10} °F, "
                f"got {offset}"
            )
            raise ValueError(msg)
        payload = bytearray(idt_34c_b_command(IDT_34C_B_CMD_SET_CALIBRATION))
        payload[1] = 1 << (probe - 1)
        payload[probe + 1] = raw & 0xFF
        await self._async_idt_34c_b_write(bytes(payload))

    async def async_start_probe_timer(
        self, probe: int, duration: float, *, count_up: bool = False
    ) -> None:
        """Start a countdown of ``duration`` seconds (or a count-up timer).

        Timers only run while the unit's clock is set, see async_set_logging.
        """
        if not 1 <= probe <= IDT_34C_B_PROBE_COUNT:
            msg = f"Probe must be 1-{IDT_34C_B_PROBE_COUNT}, got {probe}"
            raise ValueError(msg)
        start = int(time.time())
        end = start + round(duration)
        bit = 1 << (probe - 1)
        if count_up:
            bit |= IDT_34C_B_TIMER_COUNT_UP
        await self._async_idt_34c_b_write(
            struct.pack("<BBII", IDT_34C_B_CMD_SET_TIMER, bit, start, end)
        )

    async def async_cancel_probe_timer(self, probe: int) -> None:
        """Cancel a probe's timer."""
        if not 1 <= probe <= IDT_34C_B_PROBE_COUNT:
            msg = f"Probe must be 1-{IDT_34C_B_PROBE_COUNT}, got {probe}"
            raise ValueError(msg)
        await self._async_idt_34c_b_write(
            bytes([IDT_34C_B_CMD_CANCEL_TIMER, 1 << (probe - 1), 0])
        )

    async def async_set_logging(self, enabled: bool) -> None:
        """Turn on-device temperature logging (the LOG icon) on or off.

        The unit logs while its clock is set, so
        this sets or clears the clock. Logins leave the clock alone unless
        this was called, after which the choice is kept for later logins.
        """
        self._idt_34c_b_logging = enabled
        await self._async_idt_34c_b_write(idt_34c_b_time_sync(None if enabled else 0))

    @property
    def pairing_required(self) -> bool:
        """Return True if the unit refused the login and needs pairing."""
        return self._idt_34c_b_pairing_required

    def request_pairing(self, requested: bool = True) -> None:
        """Pair on the next connection instead of logging in.

        The unit's BL indicator blinks until its power button is pressed.
        Only pair when the user asks for it or the login is refused.
        """
        self._idt_34c_b_pair_requested = requested

    def _notify_callback(
        self, sender: BleakGATTCharacteristic, data: bytearray
    ) -> None:
        """Dispatch a notification to the handler for the current model."""
        _LOGGER.debug("Received notification from %s: %s", sender, data)
        if not self._running:
            return
        handler = self._notify_dispatch.get(self._device_type)
        if handler is not None:
            handler(self, sender, data)

    def _notify_iam_t1(self, sender: BleakGATTCharacteristic, data: bytearray) -> None:
        """Parse an IAM-T1 notification."""
        if (
            len(data) == IAM_T1_STATE_NOTIFY_LENGTH
            and bytes(data[1:3]) == IAM_T1_NOTIFY_STATE_PREFIX
        ):
            in_f = data[10] & 0xF
            unit = Units.TEMP_FAHRENHEIT if in_f else Units.TEMP_CELSIUS
            _LOGGER.debug("IAM-T1 unit: %s (%s)", unit, self._device_data)
            if unit != self._device_data.get("temp_unit"):
                self._device_data["temp_unit"] = unit
                if TYPE_CHECKING:
                    assert self._device_data_changed_callback is not None
                _LOGGER.debug("IAM-T1 unit changed: %s (%s)", unit, self._device_data)
                self._device_data_changed_callback(self._device_data)
        elif (
            len(data) == IAM_T1_DATA_NOTIFY_LENGTH
            and bytes(data[1:3]) == IAM_T1_NOTIFY_DATA_PREFIX
        ):
            sign = data[4] & 0xF
            temp = data[5] << 8 | data[6]
            signed_temp = (temp if sign == 0 else -temp) / 10
            humidity = (data[7] << 8 | data[8]) / 10
            co2 = data[9] << 8 | data[10]
            pressure = data[11] << 8 | data[12]
            if not self._is_humidity_plausible(humidity):
                # A garbage humidity field marks a corrupt notification; drop
                # the whole packet rather than publish any of its fields (#141).
                return
            _LOGGER.debug("IAM-T1 temperature: %s (%s)", signed_temp, self._device_data)
            if self._device_data.get("temp_unit") == Units.TEMP_FAHRENHEIT:
                # Convert to Celsius
                signed_temp = round((signed_temp - 32) * 5 / 9, 2)
            if not self._is_temperature_plausible(signed_temp):
                # Temperature here is unsigned 16-bit + a separate sign
                # nibble, so a garbage ``0xFFFF`` field decodes to ~6553 °C
                # (or ~-6553 with the sign bit set) — the same wraparound
                # shape the signed advertisement parsers now block at the
                # source. Treat it as a corrupt notification and drop the
                # whole packet rather than publish any of its fields.
                return
            if not self._is_co2_plausible(co2) or not self._is_pressure_plausible(
                pressure
            ):
                # CO2 and pressure are unsigned 16-bit fields, so a garbage
                # 0xFFFF surfaces as 65535 ppm / 65535 hPa — the same
                # corrupt-byte shape as the temperature/humidity guards
                # above. Drop the whole packet rather than publish a bogus
                # CO2/pressure reading alongside a temperature/humidity that
                # happens to land in a plausible range by chance.
                return
            self.update_predefined_sensor(
                SensorLibrary.TEMPERATURE__CELSIUS, signed_temp
            )
            self.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, humidity)
            self.update_predefined_sensor(
                SensorLibrary.CO2__CONCENTRATION_PARTS_PER_MILLION,
                co2,
            )
            self.update_predefined_sensor(SensorLibrary.PRESSURE__HPA, pressure)
            if TYPE_CHECKING:
                assert self._update_callback is not None
            self._update_callback(self._finish_update())
        else:
            _LOGGER.debug(
                "Unexpected notification from %s length: %d header: %s",
                sender,
                len(data),
                bytes(data[:3]),
            )

    @staticmethod
    def _iter_iht_2pb_frames(
        data: bytearray,
    ) -> Iterable[tuple[int, bytes]]:
        """Yield ``(command, payload)`` for each checksum-valid frame in ``data``.

        A single notification may bundle several frames back-to-back (e.g. the
        startup config burst arriving coalesced), so the buffer is walked by the
        per-frame ``<length>`` byte and each frame's checksum is verified before
        it is yielded. Frames that fail the header or checksum check are skipped
        and the walk resynchronises one byte at a time.
        """
        index = 0
        length = len(data)
        while index + IHT_2PB_FRAME_MIN_LEN <= length:
            if data[index : index + IHT_2PB_HEADER_LEN] != IHT_2PB_FRAME_HEADER:
                index += 1
                continue
            payload_len = data[index + IHT_2PB_LEN_OFFSET]
            checksum_index = index + IHT_2PB_PAYLOAD_OFFSET + payload_len
            if checksum_index >= length:
                # Declared length overshoots the buffer. A spurious ``55 aa``
                # whose length byte runs long should not abort the walk, so
                # resync one byte (like the bad-header/checksum paths); a
                # genuinely truncated tail frame just runs out and stops.
                index += 1
                continue
            if sum(data[index:checksum_index]) & 0xFF != data[checksum_index]:
                index += 1
                continue
            command = data[index + IHT_2PB_CMD_OFFSET]
            payload = bytes(data[index + IHT_2PB_PAYLOAD_OFFSET : checksum_index])
            yield command, payload
            index = checksum_index + 1

    def _notify_iht_2pb(
        self, _sender: BleakGATTCharacteristic, data: bytearray
    ) -> None:
        """Parse an IHT-2PB notification.

        The notification holds one or more ``55 aa <command> <length>
        <payload...> <checksum>`` frames. Commands 0x02/0x04/0x06 carry a
        Celsius reading for probe 1/2/3; the payload is a signed 16-bit
        big-endian value in tenths of a degree. Other frames (the Fahrenheit
        mirrors, alarm setpoints, connection bitmask) are ignored. An unplugged
        socket simply emits no frame, so there is no value-range heuristic to
        guess at occupancy. Verified against hardware in issue #222.
        """
        emitted = False
        for command, payload in self._iter_iht_2pb_frames(data):
            probe_num = IHT_2PB_PROBE_SELECTORS.get(command)
            if probe_num is None or len(payload) < IHT_2PB_TEMP_PAYLOAD_LEN:
                continue
            temp = IHT_2PB_TEMP_UNPACK(payload[:IHT_2PB_TEMP_PAYLOAD_LEN])[0] / 10
            _LOGGER.debug("IHT-2PB probe %d temperature: %s", probe_num, temp)
            self.update_predefined_sensor(
                SensorLibrary.TEMPERATURE__CELSIUS,
                temp,
                key=f"temperature_probe_{probe_num}",
                name=f"Temperature Probe {probe_num}",
            )
            emitted = True
        if not emitted:
            return
        if TYPE_CHECKING:
            assert self._update_callback is not None
        self._update_callback(self._finish_update())

    def _notify_idt_34c_b(
        self, _sender: BleakGATTCharacteristic, data: bytearray
    ) -> None:
        """Parse an IDT-34c-B notification.

        The ff01 characteristic broadcasts six probe fields at once
        as signed little-endian int16 Fahrenheit x 10, followed by a single
        trailing status byte (13 bytes total). 0x7FFE marks an unplugged probe,
        which is reported as ``None`` so a removed probe clears its sensor
        rather than reporting a bogus 3276 C. A notification of any other length
        is corrupt and dropped whole (the #141 corrupt-byte guard family).
        """
        if len(data) != IDT_34C_B_DATA_LENGTH:
            _LOGGER.debug(
                "IDT-34c-B: unexpected notification length %d (expected %d)",
                len(data),
                IDT_34C_B_DATA_LENGTH,
            )
            return
        for idx in range(IDT_34C_B_PROBE_COUNT):
            # A single signed read suffices: 0x7FFE (32766) is positive as
            # both signed and unsigned int16, so the sentinel check is identical.
            raw = struct.unpack_from("<h", data, idx * 2)[0]
            num = idx + 1
            key = f"temperature_probe_{num}"
            name = f"Temperature Probe {num}"
            if raw == IDT_34C_B_NO_PROBE:
                self.update_predefined_sensor(
                    SensorLibrary.TEMPERATURE__CELSIUS, None, key=key, name=name
                )
                continue
            temp_c = round((raw / 10.0 - 32) * 5 / 9, 1)
            self.update_predefined_sensor(
                SensorLibrary.TEMPERATURE__CELSIUS, temp_c, key=key, name=name
            )
        if self._update_callback is None:
            _LOGGER.debug("IDT-34c-B: update_callback not set, dropping update")
            return
        self._update_callback(self._finish_update())

    _notify_dispatch: ClassVar[
        dict[
            Model | None,
            Callable[
                [INKBIRDBluetoothDeviceData, BleakGATTCharacteristic, bytearray],
                None,
            ],
        ]
    ]

    @property
    def device_type(self) -> Model | None:
        """Return the device type."""
        return self._device_type

    @property
    def name(self) -> str:
        """Return the device name."""
        if (info := self._get_device_info(None)) and info.name:
            return info.name
        return self._device_type.name if self._device_type else "Unknown"

    def _set_name_and_manufacturer(
        self, service_info: BluetoothServiceInfoBleak
    ) -> None:
        if self._device_type is None:
            return
        self.set_device_manufacturer("INKBIRD")
        local_name = service_info.name
        address = service_info.address
        dev_info = MODEL_INFO[self._device_type]
        dev_type_name = dev_info.name
        if dev_info.use_local_name_for_device:
            self.set_device_name(f"{local_name} {short_address(address)}")
            self.set_device_type(f"{local_name[0]}{dev_type_name[1:]}")
        else:
            self.set_device_name(f"{dev_type_name} {short_address(address)}")
            self.set_device_type(dev_type_name)

    def _detect_device_type(
        self,
        service_info: BluetoothServiceInfoBleak,
        manufacturer_data: dict[int, bytes],
        data: bytes,
        msg_length: int,
    ) -> bool:
        """Identify the device type from advertisement data.

        Set ``self._device_type`` and return ``True`` when a known model is
        recognised, or return ``False`` when the advertisement does not match
        any supported device. The branchy match chain keeps this above the
        mccabe threshold; it is a single linear dispatch by design.
        """
        lower_name = service_info.name.lower()
        if (lower_name in INKBIRD_NAMES) and (
            msg_length in SENSOR_MSG_LENGTHS
            or "0000fff0-0000-1000-8000-00805f9b34fb" in service_info.service_uuids
            or "0000ff00-0000-1000-8000-00805f9b34fb" in service_info.service_uuids
        ):
            self._device_type = INKBIRD_NAMES[lower_name]
        elif lower_name.startswith("ink@iht-2pb"):
            # The IHT-2PB advertises as "Ink@IHT-2PB#<suffix>" and carries
            # no usable payload; identify it by name prefix and let the
            # notify flow (async_start) read its probes over GATT.
            self._device_type = Model.IHT_2PB
        elif is_bbq(lower_name) and msg_length in BBQ_LENGTH_TO_TYPE:
            self._device_type = BBQ_LENGTH_TO_TYPE[msg_length]
        elif (
            msg_length == EIGHTEEN_BYTE_MESSAGE_LENGTH
            and GENERIC_18_MANUFACTURER_ID in manufacturer_data
            and "0000fff0-0000-1000-8000-00805f9b34fb" in service_info.service_uuids
            and manufacturer_data[GENERIC_18_MANUFACTURER_ID].endswith(b"\x00\x00\x00")
        ):
            self._device_type = Model.GENERIC_18
        elif IAM_T1_MANUFACTURER_ID in manufacturer_data and manufacturer_data[
            IAM_T1_MANUFACTURER_ID
        ].startswith(b"AC-6200"):
            # AC-6200
            self._device_type = Model.IAM_T1
        elif (
            msg_length == SEVENTEEN_BYTE_MESSAGE_LENGTH
            and IAM_T2_MANUFACTURER_ID in manufacturer_data
            and data[2:4] == IAM_T2_MAC_PREFIX  # MAC starts with 00:62
        ):
            # IAM-T2
            self._device_type = Model.IAM_T2
        else:
            return False
        return True

    def _start_update(self, service_info: BluetoothServiceInfoBleak) -> None:
        """Update from BLE advertisement data."""
        _LOGGER.debug("Parsing inkbird BLE advertisement data: %s", service_info)
        if self._device_type is None and (
            detected := NO_ADV_NOTIFY_NAMES.get(service_info.name.lower())
        ):
            # The IDT-34c-B advertises only its name and the ff00 service UUID —
            # no manufacturer data — so it must be matched here, before the
            # manufacturer-data guard below. The match is scoped to the exact
            # local name so guarded detection for every other model is left
            # untouched; the notify flow (async_start) reads its probes over
            # GATT.
            self._device_type = detected
        if not (manufacturer_data := service_info.manufacturer_data):
            self._set_name_and_manufacturer(service_info)
            return
        last_id = list(manufacturer_data)[-1]
        data = int(last_id).to_bytes(2, byteorder="little") + manufacturer_data[last_id]
        msg_length = len(data)
        # If we do not know the device type yet, try to determine it from the
        # advertisement data.
        if self._device_type in (
            None,
            Model.GENERIC_18,
        ) and not self._detect_device_type(
            service_info, manufacturer_data, data, msg_length
        ):
            return
        self._set_name_and_manufacturer(service_info)
        if TYPE_CHECKING:
            assert self._device_type is not None
        if not MODEL_INFO[self._device_type].parse_adv:
            # Device does not support parsing advertisement data
            return
        excludes = MANUFACTURER_DATA_ID_EXCLUDES if len(manufacturer_data) > 1 else None
        changed_manufacturer_data = self.changed_manufacturer_data(
            service_info, excludes
        )
        if not changed_manufacturer_data:
            return
        if service_info.raw is None and len(changed_manufacturer_data) > 1:
            # Without raw advertisement bytes, multiple changed entries are
            # ambiguous (missed packets / new source) so we wait for the
            # next update. When raw is available, changed_manufacturer_data
            # reflects only the current packet, so trust the last entry.
            return
        last_id = list(changed_manufacturer_data)[-1]
        data = (
            int(last_id).to_bytes(2, byteorder="little")
            + changed_manufacturer_data[last_id]
        )

        _LOGGER.debug("Parsing INKBIRD BLE advertisement data: %s", data)
        self._device_type_dispatch[self._device_type](self, data, msg_length)
        self._last_full_update = service_info.time

    def poll_needed(
        self, service_info: BluetoothServiceInfoBleak, last_poll: float | None
    ) -> bool:
        """Return whether the device needs a connectable poll for this update.

        Called every time we get a ``service_info`` for a device, or manually.

        For models that broadcast their readings, the recency check uses
        ``service_info.time`` rather than ``self._last_full_update`` so a
        healthy device whose readings have not changed (and whose repeat
        advertisements are therefore deduplicated before the parser runs) does
        not get marked as needing a connectable poll.

        For poll-only models (``GATT_POLL_MODELS``) the advertisement carries no
        readings, so its freshness is irrelevant; the gate is instead the time
        since the last successful poll (``last_poll`` is the number of seconds
        since the last poll, or ``None`` if the device has never been polled).
        """
        if not self._supports_polling:
            poll_needed = False
        elif self._device_type in GATT_POLL_MODELS:
            poll_needed = last_poll is None or last_poll > MIN_POLL_INTERVAL
        else:
            poll_needed = (
                not self._last_full_update
                or (monotonic_time_coarse() - service_info.time) > MIN_POLL_INTERVAL
            )
        _LOGGER.debug("Poll needed for INKBIRD device %s: %s", self.name, poll_needed)
        return poll_needed

    @property
    def _supports_polling(self) -> bool:
        """Return True if the device supports polling."""
        return self._device_type is not None and (
            (
                self._device_type in SENSOR_MODELS
                and MODEL_INFO[self._device_type].supports_polling
            )
            or self._device_type in GATT_POLL_MODELS
        )

    async def _async_connect_and_read(self, ble_device: BLEDevice) -> bytes:
        """Connect to the device and read the data characteristic."""
        _LOGGER.debug("Polling INKBIRD device %s", self.name)
        # Try to connect to the device and read the data characteristic
        # up to 2 times.
        # If the first attempt fails, clear the cache and try again.
        # This is needed because the cache may contain old data.
        # If the second attempt fails, raise an error.
        data = await async_connect_action(ble_device, self._async_poll_action)
        if TYPE_CHECKING:
            assert data is not None
        return data

    async def _async_poll_action(
        self, client: BleakClientWithServiceCache
    ) -> bytes | None:
        """Poll the device for updates."""
        if TYPE_CHECKING:
            assert self._device_type is not None
        dev_info = MODEL_INFO[self._device_type]
        service = client.services.get_service(dev_info.service_uuid)
        if self._device_type is Model.INT_11I_B:
            return await self._async_read_int_11i_b(client, service)
        char = service.get_characteristic(dev_info.characteristic_uuid)
        return await client.read_gatt_char(char)

    async def _async_read_int_11i_b(
        self, client: BleakClientWithServiceCache, service: Any
    ) -> bytes:
        """Read the INT-11I-B temperature and battery characteristics.

        Unlike the INT-11P-B (single ``fff1`` read), the INT-11I-B exposes
        temperature on ``ff01`` and the two battery levels on the standard
        ``2a19`` characteristic. The two reads are concatenated into a single
        buffer — temperature first (2 bytes), then battery (2 bytes) — so the
        existing ``async_poll`` short-read guards still apply. The battery
        characteristic is optional: if it is absent we return temperature only.
        """
        temp_char = service.get_characteristic(INT_11I_B_TEMP_CHARACTERISTIC_UUID)
        temperature = await client.read_gatt_char(temp_char)
        if len(temperature) < INT_11I_B_TEMP_READ_LEN:
            # A short temperature read must stay short so the decode guard drops
            # it; appending the battery bytes would backfill the temp slot.
            return bytes(temperature)
        battery = b""
        batt_char = service.get_characteristic(INT_11I_B_BATTERY_CHARACTERISTIC_UUID)
        if batt_char is not None:
            battery = await client.read_gatt_char(batt_char)
        return bytes(temperature[:2]) + bytes(battery[:2])

    def _poll_read_too_short(self, payload: bytes, minimum: int) -> bool:
        """Return ``True`` (and log) when a GATT poll read is undersized.

        A device that returns fewer bytes than a decode path needs would
        otherwise crash that path while slicing; callers skip the decode so the
        poll yields no values rather than raising. Mirrors the INT-11P-B guard.
        """
        if len(payload) < minimum:
            _LOGGER.debug(
                "%s poll read too short (%d bytes, need %d): %s",
                self.name,
                len(payload),
                minimum,
                payload,
            )
            return True
        return False

    async def async_poll(self, ble_device: BLEDevice) -> SensorUpdate:
        """Poll the device for updates."""
        payload = await self._async_connect_and_read(ble_device)
        if self._device_type in EIGHTEEN_BYTE_SENSOR_MODELS:
            if not self._poll_read_too_short(payload, EIGHTEEN_BYTE_POLL_MIN_READ_LEN):
                self._update_eighteen_byte_model_from_raw(payload[5:9], payload[9])
        elif self._device_type in NINE_BYTE_SENSOR_MODELS:
            # Battery doesn't seem to be available for these models
            # but it is in the advertisement data
            if not self._poll_read_too_short(payload, NINE_BYTE_POLL_MIN_READ_LEN):
                self._update_nine_byte_model_from_raw(payload[0:4], None)
        elif self._device_type == Model.INT_11P_B:
            self._update_int_11p_b_from_raw(payload)
        elif self._device_type == Model.INT_11I_B:
            self._update_int_11i_b_from_raw(payload)
        return self._finish_update()

    def _update_bbq_model(self, data: bytes, _msg_length: int) -> None:
        """Update a BBQ sensor model."""
        # Some are iBBQ, some are xBBQ
        if TYPE_CHECKING:
            assert self._device_type is not None
        xvalue = data[10:]
        for idx, temp in enumerate(MODEL_INFO[self._device_type].unpacker(xvalue)):
            if temp in BBQ_PROBE_NOT_CONNECTED:
                # Probe not plugged in; skip it instead of reporting 6553.5°C.
                continue
            num = idx + 1
            self.update_predefined_sensor(
                SensorLibrary.TEMPERATURE__CELSIUS,
                convert_temperature(temp),
                key=f"temperature_probe_{num}",
                name=f"Temperature Probe {num}",
            )

    def _update_nine_byte_model(self, data: bytes, _msg_length: int) -> None:
        """Update the sensor values for a 9 byte model."""
        self._update_nine_byte_model_from_raw(data[0:4], data[7])

    def _update_nine_byte_model_from_raw(
        self, temp_hum_bytes: bytes, bat: int | None
    ) -> None:
        if TYPE_CHECKING:
            assert self._device_type is not None
        temp, hum = MODEL_INFO[self._device_type].unpacker(temp_hum_bytes)
        # Only some models report humidity: IBS-TH always, IBS-TH2 unless the
        # humidity field holds one of the "no sensor" values sent by the
        # IBS-P01B. In that case skip humidity but keep temperature and battery.
        reports_humidity = self._device_type == Model.IBS_TH or (
            self._device_type == Model.IBS_TH2 and hum not in HUMIDITY_SENSOR_NOT_FITTED
        )
        humidity = hum / 100
        if reports_humidity and not self._is_humidity_plausible(humidity):
            # Humidity is parsed unsigned (``<hH``); a garbage 0xFFFF field
            # surfaces as 655.35%. Like the 18-byte and IAM paths, treat an
            # impossible humidity as a corrupt packet and drop the whole
            # reading rather than publish any of its fields (#141).
            return
        if bat is not None and not self._is_battery_plausible(bat):
            # Garbage battery byte (e.g. 0xFF -> 255%) marks a corrupt packet;
            # drop the whole reading to match the humidity/temperature family.
            return
        self.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, temp / 100)
        if reports_humidity:
            self.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, humidity)
        if bat is not None:
            # Battery is only available in the advertisement data
            # for some models
            self.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, bat)

    def _update_eighteen_byte_model(self, data: bytes, _msg_length: int) -> None:
        """Update the sensor values for a 18 byte model."""
        self._update_eighteen_byte_model_from_raw(data[6:10], data[10])

    def _is_humidity_plausible(self, humidity: float) -> bool:
        """Return ``False`` for a physically impossible humidity reading.

        Relative humidity cannot exceed 100%; a higher value (e.g. a garbage
        ``0xFFFF`` field -> 6553.5%) marks a corrupt packet. Callers drop the
        whole reading rather than let it pollute the sensor history. Shared by
        every humidity-bearing decode path. See #141.
        """
        if humidity > MAX_PLAUSIBLE_HUMIDITY:
            _LOGGER.debug(
                "Ignoring corrupt reading from %s: humidity %.1f%% exceeds 100%%",
                self.name,
                humidity,
            )
            return False
        return True

    def _is_temperature_plausible(self, temperature_c: float) -> bool:
        """Return ``False`` for an ambient temperature outside plausible Celsius range.

        Scoped to **ambient/indoor-air** decoders whose protocol cannot be
        made signed at the source (currently only the IAM-T1 sign-nibble
        notify packet). A garbage 16-bit field there decodes to ~6553 °C,
        the same wraparound the signed advertisement parsers now block —
        this guard catches it on the notify side. Callers drop the whole
        packet rather than publish a temperature outside
        ``MAX_PLAUSIBLE_AMBIENT_TEMPERATURE_CELSIUS``.

        **Not valid for BBQ probe decoders** (iBBQ-1/2/4/6), which spec up
        to ~300 °C — those would need their own higher ceiling if a real
        corruption case ever appears there.
        """
        if abs(temperature_c) > MAX_PLAUSIBLE_AMBIENT_TEMPERATURE_CELSIUS:
            _LOGGER.debug(
                "Ignoring corrupt reading from %s: temperature %.1f °C "
                "exceeds plausible range",
                self.name,
                temperature_c,
            )
            return False
        return True

    def _is_co2_plausible(self, co2_ppm: int) -> bool:
        """Return ``False`` for a CO2 reading outside the plausible range.

        Scoped to the IAM-T1 notify path, whose protocol encodes CO2 as an
        unsigned 16-bit field. A garbage ``0xFFFF`` decodes to 65535 ppm —
        the same wraparound shape as the #141 humidity / #155 temperature
        families. Callers drop the whole packet rather than publish a value
        above ``MAX_PLAUSIBLE_CO2_PPM`` (40000 ppm — well above any indoor
        or industrial sensor's real range).
        """
        if co2_ppm > MAX_PLAUSIBLE_CO2_PPM:
            _LOGGER.debug(
                "Ignoring corrupt reading from %s: CO2 %d ppm exceeds plausible range",
                self.name,
                co2_ppm,
            )
            return False
        return True

    def _is_pressure_plausible(self, pressure_hpa: int) -> bool:
        """Return ``False`` for atmospheric pressure outside the plausible range.

        Scoped to the IAM-T1 notify path, whose protocol encodes pressure as
        an unsigned 16-bit field. A garbage ``0xFFFF`` decodes to 65535 hPa —
        the same corrupt-byte shape as the CO2 / humidity / temperature
        guards. Real atmospheric pressure spans roughly 870-1085 hPa;
        ``MAX_PLAUSIBLE_PRESSURE_HPA`` (1200 hPa) is a generous ceiling that
        still catches the wraparound. Callers drop the whole packet on an
        implausible value.
        """
        if pressure_hpa > MAX_PLAUSIBLE_PRESSURE_HPA:
            _LOGGER.debug(
                "Ignoring corrupt reading from %s: pressure %d hPa "
                "exceeds plausible range",
                self.name,
                pressure_hpa,
            )
            return False
        return True

    def _is_battery_plausible(self, battery: int) -> bool:
        """Return ``False`` for a battery percentage that cannot physically exist.

        Advertisement and poll decoders read battery from a raw byte; a garbage
        0xFF surfaces as 255% (or 127% after INT-11P-B's mask/shift), the same
        corrupt-packet shape as the #141 humidity and #155 temperature families.
        Callers drop the whole reading rather than publish an impossible
        battery alongside potentially-corrupt temperature/humidity fields.
        """
        if battery > MAX_PLAUSIBLE_BATTERY_PERCENTAGE:
            _LOGGER.debug(
                "Ignoring corrupt reading from %s: battery %d%% exceeds 100%%",
                self.name,
                battery,
            )
            return False
        return True

    def _update_eighteen_byte_model_from_raw(
        self, temp_hum_bytes: bytes, bat: int
    ) -> None:
        """Update the sensor values for a 18 byte model."""
        if TYPE_CHECKING:
            assert self._device_type is not None
        temp, hum = MODEL_INFO[self._device_type].unpacker(temp_hum_bytes)
        humidity = hum / 10
        if not self._is_humidity_plausible(humidity):
            return
        if not self._is_battery_plausible(bat):
            # Garbage battery byte (e.g. 0xFF -> 255%) marks a corrupt packet;
            # drop the whole reading to match the humidity/temperature family.
            return
        self.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, temp / 10)
        self.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, bat)
        if hum != 0:
            self.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, humidity)

    def _update_seventeen_byte_model(self, data: bytes, _msg_length: int) -> None:
        """Update the sensor values for 17-byte sensor models (IAM-T2)."""
        # Data format is 17 bytes total: a 2-byte manufacturer ID followed by
        # a 15-byte payload laid out as 6 bytes of MAC, 1 unknown byte, 1
        # status byte, then 2 bytes each of temperature, humidity and CO2, and
        # finally 1 battery byte.

        # Parse status byte
        status = data[9]

        # Parse sensor values (all big-endian). Temperature is signed: sub-zero
        # readings arrive as two's-complement (e.g. -5.0C -> 0xFFCE). Parsing it
        # unsigned reports ~6553C for any negative temperature (see #155 family).
        temperature_raw = int.from_bytes(data[10:12], "big", signed=True)
        humidity = ((data[12] << 8) | data[13]) / 10.0
        co2 = (data[14] << 8) | data[15]

        # Temperature is in tenths of degrees
        if status & 0x02:  # Fahrenheit mode
            temperature_f = temperature_raw / 10.0
            temperature_c = (temperature_f - 32) * 5 / 9
        else:  # Celsius mode
            temperature_c = temperature_raw / 10.0

        # Battery is intentionally not reported: its encoding is unconfirmed
        # (one device reported a raw value of 145 for 75%), so it is omitted
        # rather than published incorrectly.

        if not self._is_humidity_plausible(humidity):
            # A garbage humidity field marks a corrupt advertisement; drop the
            # whole reading rather than publish any of its fields (#141).
            return

        self.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, temperature_c)
        self.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, humidity)
        self.update_predefined_sensor(
            SensorLibrary.CO2__CONCENTRATION_PARTS_PER_MILLION, co2
        )

    def _update_int_11p_b_from_raw(self, payload: bytes) -> None:
        """Update the sensor values for an INT-11P-B GATT read.

        The probe exposes a small fixed-layout buffer on its ``fff1``
        characteristic instead of broadcasting readings. Decoding follows the
        community reverse-engineering referenced from issue #41.
        """
        if len(payload) < INT_11P_B_MIN_READ_LEN:
            _LOGGER.debug(
                "INT-11P-B read too short (%d bytes): %s", len(payload), payload
            )
            return
        probe_battery = payload[INT_11P_B_PROBE_BATTERY_INDEX] & INT_11P_B_BATTERY_MASK
        case_battery = payload[INT_11P_B_CASE_BATTERY_INDEX] >> 1
        if not self._is_battery_plausible(
            probe_battery
        ) or not self._is_battery_plausible(case_battery):
            # The 7-bit mask / >>1 shift caps these at 127 — still impossible.
            # A garbage byte here marks a corrupt read; drop the whole packet
            # to match the humidity/temperature corrupt-input family.
            return
        self.update_predefined_sensor(
            SensorLibrary.TEMPERATURE__CELSIUS,
            payload[INT_11P_B_PROBE_TEMP_INDEX],
            key="temperature_probe",
            name="Probe Temperature",
        )
        ambient_temp = payload[INT_11P_B_AMBIENT_TEMP_INDEX]
        if ambient_temp:
            # An ambient reading of 0 means the probe is not reporting an
            # ambient value (the community config filters it out), so skip it.
            self.update_predefined_sensor(
                SensorLibrary.TEMPERATURE__CELSIUS,
                ambient_temp,
                key="temperature_ambient",
                name="Ambient Temperature",
            )
        self.update_predefined_sensor(
            SensorLibrary.BATTERY__PERCENTAGE,
            probe_battery,
            key="probe_battery",
            name="Probe Battery",
        )
        self.update_predefined_sensor(
            SensorLibrary.BATTERY__PERCENTAGE,
            case_battery,
            key="case_battery",
            name="Case Battery",
        )

    def _update_int_11i_b_from_raw(self, payload: bytes) -> None:
        """Update the sensor values for an INT-11I-B GATT read.

        ``payload`` is the temperature read (``ff01``) followed by the optional
        battery read (``2a19``), concatenated by ``_async_read_int_11i_b``. The
        decode follows the working community ESPHome config from issue #238:
        the temperature is a little-endian uint16 of Fahrenheit x 100, and the
        battery characteristic carries the base-station and probe percentages.

        No temperature plausibility ceiling is applied — this is a food probe
        whose legitimate range exceeds the room-sensor boundary-net limit (see
        the IHT-2PB / BBQ probe handling). Each battery is reported only when
        it is physically plausible, matching the INT-11P-B corrupt-read guard.
        """
        if self._poll_read_too_short(payload, INT_11I_B_TEMP_READ_LEN):
            return
        (raw_fahrenheit,) = struct.unpack("<H", payload[:INT_11I_B_TEMP_READ_LEN])
        celsius = round(((raw_fahrenheit / 100.0) - 32.0) * 5.0 / 9.0, 1)
        self.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, celsius)
        if len(payload) < INT_11I_B_FULL_READ_LEN:
            # Battery characteristic was absent or returned a short read; the
            # temperature above is still valid, so emit it without batteries.
            return
        for index, key, name in (
            (INT_11I_B_STATION_BATTERY_INDEX, "station_battery", "Station Battery"),
            (INT_11I_B_PROBE_BATTERY_INDEX, "probe_battery", "Probe Battery"),
        ):
            battery = payload[index]
            if self._is_battery_plausible(battery):
                self.update_predefined_sensor(
                    SensorLibrary.BATTERY__PERCENTAGE, battery, key=key, name=name
                )

    _device_type_dispatch: ClassVar[
        dict[Model, Callable[[INKBIRDBluetoothDeviceData, bytes, int], None]]
    ]


INKBIRDBluetoothDeviceData._device_type_dispatch = {  # noqa: SLF001
    **dict.fromkeys(
        BBQ_MODELS,
        INKBIRDBluetoothDeviceData._update_bbq_model,  # noqa: SLF001
    ),
    **dict.fromkeys(
        NINE_BYTE_SENSOR_MODELS,
        INKBIRDBluetoothDeviceData._update_nine_byte_model,  # noqa: SLF001
    ),
    **dict.fromkeys(
        EIGHTEEN_BYTE_SENSOR_MODELS,
        INKBIRDBluetoothDeviceData._update_eighteen_byte_model,  # noqa: SLF001
    ),
    **dict.fromkeys(
        SEVENTEEN_BYTE_SENSOR_MODELS,
        INKBIRDBluetoothDeviceData._update_seventeen_byte_model,  # noqa: SLF001
    ),
}

INKBIRDBluetoothDeviceData._notify_dispatch = {  # noqa: SLF001
    Model.IAM_T1: INKBIRDBluetoothDeviceData._notify_iam_t1,  # noqa: SLF001
    Model.IHT_2PB: INKBIRDBluetoothDeviceData._notify_iht_2pb,  # noqa: SLF001
    Model.IDT_34C_B: INKBIRDBluetoothDeviceData._notify_idt_34c_b,  # noqa: SLF001
}
