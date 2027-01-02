"""Tests for IDT-34c-B GATT notify support (issue #230)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from bleak.backends.device import BLEDevice
from bleak.exc import BleakError
from bluetooth_data_tools import monotonic_time_coarse
from habluetooth import BluetoothServiceInfoBleak

from inkbird_ble import (
    IDT34cBProbeAlarm,
    IDT34cBProbeTimer,
    INKBIRDBluetoothDeviceData,
    INKBIRDNotConnectedError,
    Model,
    Units,
)
from inkbird_ble.parser import IDT_34C_B_BATTERY_UUID

if TYPE_CHECKING:
    from collections.abc import Callable
    from uuid import UUID

    from sensor_state_data import SensorUpdate


def _service_info(name: str = "IDT-34c-B") -> BluetoothServiceInfoBleak:
    return BluetoothServiceInfoBleak(
        name=name,
        manufacturer_data={},
        service_uuids=["0000ff00-0000-1000-8000-00805f9b34fb"],
        address="A4:C1:38:81:F1:4C",
        rssi=-50,
        service_data={},
        source="local",
        device=BLEDevice(name=name, address="A4:C1:38:81:F1:4C", details={}),
        time=monotonic_time_coarse(),
        advertisement=None,
        connectable=True,
        tx_power=0,
        raw=None,
    )


def test_idt_34c_b_detected_by_name() -> None:
    """The IDT-34c-B carries no manufacturer data, so it is matched by name.

    Its advertisement only contains the local name and the ff00 service UUID;
    detection therefore happens before the manufacturer-data guard in
    ``_start_update``. The match must be case-insensitive.
    """
    parser = INKBIRDBluetoothDeviceData()
    parser.update(_service_info("IDT-34c-B"))
    assert parser.device_type is Model.IDT_34C_B
    assert parser.uses_notify is True


@pytest.mark.asyncio
async def test_notify_idt_34c_b_temperature_decode() -> None:
    """Decode the live ff01 capture from issue #230.

    Capture ``6A 03 FE 7F FE 7F 87 03 FE 7F FE 7F 7F`` (two probes plugged):

    * probe 1 = 0x036A = 874 -> 87.4 F -> 30.8 C
    * probe 4 = 0x0387 = 903 -> 90.3 F -> 32.4 C
    * probes 2/3/5/6 = 0x7FFE (unplugged) -> ``None``

    The battery is read from the standard 2a19 characteristic before the
    notification subscription, so it appears in the same update.
    """
    updates: list[SensorUpdate] = []

    def _update_callback(update: SensorUpdate) -> None:
        updates.append(update)

    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B, {}, _update_callback, None)
    service_info = _service_info()
    parser.update(service_info)
    assert parser.uses_notify is True

    capture = bytes.fromhex("6a03fe7ffe7f8703fe7ffe7f7f")

    async def start_notify_mock(
        uuid: UUID, callback: Callable[[UUID, bytes], None]
    ) -> None:
        callback(uuid, capture)

    async def read_gatt_char_mock(uuid: UUID) -> bytes:
        assert uuid == IDT_34C_B_BATTERY_UUID
        return b"\x55"  # 85 %

    mock_client = MagicMock(
        start_notify=start_notify_mock,
        read_gatt_char=read_gatt_char_mock,
        disconnect=AsyncMock(),
        write_gatt_char=AsyncMock(),
    )
    with patch("inkbird_ble.parser.establish_connection", return_value=mock_client):
        await parser.async_start(
            service_info,
            BLEDevice(address="A4:C1:38:81:F1:4C", name="IDT-34c-B", details={}),
        )
        await asyncio.sleep(0)
        await parser.async_stop()

    assert updates, "expected a temperature update"
    values: dict[str, Any] = {
        key.key: value.native_value for key, value in updates[-1].entity_values.items()
    }
    assert values["temperature_probe_1"] == 30.8
    assert values["temperature_probe_2"] is None
    assert values["temperature_probe_3"] is None
    assert values["temperature_probe_4"] == 32.4
    assert "temperature_probe_5" not in values
    assert "temperature_probe_6" not in values
    assert values["battery"] == 85


@pytest.mark.asyncio
async def test_notify_idt_34c_b_battery_read_failure_still_emits_temps() -> None:
    """A failed battery read must not abort the temperature update."""
    updates: list[SensorUpdate] = []

    def _update_callback(update: SensorUpdate) -> None:
        updates.append(update)

    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B, {}, _update_callback, None)
    service_info = _service_info()
    parser.update(service_info)

    capture = bytes.fromhex("6a03fe7ffe7f8703fe7ffe7f7f")

    async def start_notify_mock(
        uuid: UUID, callback: Callable[[UUID, bytes], None]
    ) -> None:
        callback(uuid, capture)

    mock_client = MagicMock(
        start_notify=start_notify_mock,
        read_gatt_char=AsyncMock(side_effect=BleakError("no battery char")),
        disconnect=AsyncMock(),
        write_gatt_char=AsyncMock(),
    )
    with patch("inkbird_ble.parser.establish_connection", return_value=mock_client):
        await parser.async_start(
            service_info,
            BLEDevice(address="A4:C1:38:81:F1:4C", name="IDT-34c-B", details={}),
        )
        await asyncio.sleep(0)
        await parser.async_stop()

    values: dict[str, Any] = {
        key.key: value.native_value for key, value in updates[-1].entity_values.items()
    }
    assert values["temperature_probe_1"] == 30.8
    assert "battery" not in values


@pytest.mark.asyncio
async def test_notify_idt_34c_b_battery_empty_read_omits_battery() -> None:
    """An empty 2a19 read logs and omits battery, but temps still emit."""
    updates: list[SensorUpdate] = []

    def _update_callback(update: SensorUpdate) -> None:
        updates.append(update)

    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B, {}, _update_callback, None)
    service_info = _service_info()
    parser.update(service_info)

    capture = bytes.fromhex("6a03fe7ffe7f8703fe7ffe7f7f")

    async def start_notify_mock(
        uuid: UUID, callback: Callable[[UUID, bytes], None]
    ) -> None:
        callback(uuid, capture)

    mock_client = MagicMock(
        start_notify=start_notify_mock,
        read_gatt_char=AsyncMock(return_value=b""),
        disconnect=AsyncMock(),
        write_gatt_char=AsyncMock(),
    )
    with patch("inkbird_ble.parser.establish_connection", return_value=mock_client):
        await parser.async_start(
            service_info,
            BLEDevice(address="A4:C1:38:81:F1:4C", name="IDT-34c-B", details={}),
        )
        await asyncio.sleep(0)
        await parser.async_stop()

    values: dict[str, Any] = {
        key.key: value.native_value for key, value in updates[-1].entity_values.items()
    }
    assert values["temperature_probe_1"] == 30.8
    assert "battery" not in values


@pytest.mark.asyncio
async def test_notify_idt_34c_b_implausible_battery_dropped() -> None:
    """An implausible (>100%) first battery byte is dropped; temps still emit."""
    updates: list[SensorUpdate] = []

    def _update_callback(update: SensorUpdate) -> None:
        updates.append(update)

    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B, {}, _update_callback, None)
    service_info = _service_info()
    parser.update(service_info)

    capture = bytes.fromhex("6a03fe7ffe7f8703fe7ffe7f7f")

    async def start_notify_mock(
        uuid: UUID, callback: Callable[[UUID, bytes], None]
    ) -> None:
        callback(uuid, capture)

    mock_client = MagicMock(
        start_notify=start_notify_mock,
        read_gatt_char=AsyncMock(return_value=b"\xff"),  # 255% -> implausible
        disconnect=AsyncMock(),
        write_gatt_char=AsyncMock(),
    )
    with patch("inkbird_ble.parser.establish_connection", return_value=mock_client):
        await parser.async_start(
            service_info,
            BLEDevice(address="A4:C1:38:81:F1:4C", name="IDT-34c-B", details={}),
        )
        await asyncio.sleep(0)
        await parser.async_stop()

    values: dict[str, Any] = {
        key.key: value.native_value for key, value in updates[-1].entity_values.items()
    }
    assert values["temperature_probe_1"] == 30.8
    assert "battery" not in values


@pytest.mark.asyncio
async def test_notify_idt_34c_b_battery_timeout_still_emits_temps() -> None:
    """A TimeoutError on the battery read must not abort the temperature update."""
    updates: list[SensorUpdate] = []

    def _update_callback(update: SensorUpdate) -> None:
        updates.append(update)

    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B, {}, _update_callback, None)
    service_info = _service_info()
    parser.update(service_info)

    capture = bytes.fromhex("6a03fe7ffe7f8703fe7ffe7f7f")

    async def start_notify_mock(
        uuid: UUID, callback: Callable[[UUID, bytes], None]
    ) -> None:
        callback(uuid, capture)

    mock_client = MagicMock(
        start_notify=start_notify_mock,
        read_gatt_char=AsyncMock(side_effect=TimeoutError()),
        disconnect=AsyncMock(),
        write_gatt_char=AsyncMock(),
    )
    with patch("inkbird_ble.parser.establish_connection", return_value=mock_client):
        await parser.async_start(
            service_info,
            BLEDevice(address="A4:C1:38:81:F1:4C", name="IDT-34c-B", details={}),
        )
        await asyncio.sleep(0)
        await parser.async_stop()

    values: dict[str, Any] = {
        key.key: value.native_value for key, value in updates[-1].entity_values.items()
    }
    assert values["temperature_probe_1"] == 30.8
    assert "battery" not in values


@pytest.mark.asyncio
async def test_notify_idt_34c_b_without_update_callback() -> None:
    """A notification with no update callback set is dropped without error."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B, {})
    service_info = _service_info()
    parser.update(service_info)

    capture = bytes.fromhex("6a03fe7ffe7f8703fe7ffe7f7f")

    async def start_notify_mock(
        uuid: UUID, callback: Callable[[UUID, bytes], None]
    ) -> None:
        callback(uuid, capture)

    mock_client = MagicMock(
        start_notify=start_notify_mock,
        read_gatt_char=AsyncMock(return_value=b"\x55"),
        disconnect=AsyncMock(),
        write_gatt_char=AsyncMock(),
    )
    with patch("inkbird_ble.parser.establish_connection", return_value=mock_client):
        await parser.async_start(
            service_info,
            BLEDevice(address="A4:C1:38:81:F1:4C", name="IDT-34c-B", details={}),
        )
        await asyncio.sleep(0)
        await parser.async_stop()


def _login_client(
    replies: dict[int, str],
) -> tuple[MagicMock, list[bytes]]:
    """A client whose unit answers ff02 writes by opcode."""
    callbacks: dict[str, Callable[[Any, bytes], None]] = {}
    writes: list[bytes] = []

    async def start_notify_mock(
        uuid: Any, callback: Callable[[Any, bytes], None]
    ) -> None:
        callbacks[str(uuid)] = callback

    async def write_mock(uuid: Any, data: bytes, **_: Any) -> None:
        writes.append(bytes(data))
        if (reply := replies.get(data[0])) is not None:
            callbacks[str(uuid)](uuid, bytes.fromhex(reply))

    client = MagicMock(start_notify=start_notify_mock, write_gatt_char=write_mock)
    return client, writes


@pytest.mark.asyncio
async def test_idt_34c_b_login_handshake() -> None:
    """The fb challenge is answered with fc; the unit acknowledges fc 00."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    client, writes = _login_client({0xFB: "fb29720427dbb7", 0xFC: "fc00"})
    assert await parser._async_idt_34c_b_login(client) is True  # noqa: SLF001
    assert [w[0] for w in writes] == [0xFB, 0xFC]
    assert writes[0] == bytes.fromhex("fb000000000000")
    assert [len(w) for w in writes] == [7, 8]


@pytest.mark.asyncio
async def test_idt_34c_b_login_ignored() -> None:
    """A unit that wants pairing sends a challenge but ignores the answer."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    client, writes = _login_client({0xFB: "fb59162a364ecc"})  # captured
    with patch("inkbird_ble.parser.IDT_34C_B_LOGIN_TIMEOUT", 0.01):
        assert await parser._async_idt_34c_b_login(client) is False  # noqa: SLF001
    assert [w[0] for w in writes] == [0xFB, 0xFC]


def _connected_parser() -> tuple[INKBIRDBluetoothDeviceData, list[bytes]]:
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    writes: list[bytes] = []

    async def write_mock(_uuid: Any, data: bytes, **_: Any) -> None:
        writes.append(bytes(data))

    parser._idt_34c_b_client = MagicMock(write_gatt_char=write_mock)  # noqa: SLF001
    return parser, writes


def test_idt_34c_b_settings_subscription() -> None:
    """Settings reports notify subscribers until they unsubscribe."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    calls: list[None] = []
    unsubscribe = parser.subscribe_settings(lambda: calls.append(None))
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("0443"))
    on_command(MagicMock(), bytearray.fromhex("fc00"))  # login ack: not a setting
    assert len(calls) == 1
    unsubscribe()
    on_command(MagicMock(), bytearray.fromhex("0446"))
    assert parser.settings.display_unit is Units.TEMP_FAHRENHEIT
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_idt_34c_b_display_unit() -> None:
    """The display unit is reported and set with 03/04 43|46."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("0443"))  # captured from a real unit
    assert parser.settings.display_unit is Units.TEMP_CELSIUS
    await parser.async_set_display_unit(Units.TEMP_CELSIUS)
    await parser.async_set_display_unit(Units.TEMP_FAHRENHEIT)
    assert [w.hex() for w in writes] == ["03430000000000", "03460000000000"]


@pytest.mark.asyncio
async def test_idt_34c_b_settings_need_a_connection() -> None:
    """Settings are refused while disconnected and for other models."""
    parser, writes = _connected_parser()
    parser._idt_34c_b_client = None  # noqa: SLF001
    assert parser.settings_available is False
    with pytest.raises(INKBIRDNotConnectedError):
        await parser._async_idt_34c_b_write(b"\x04")  # noqa: SLF001
    assert writes == []
    other = INKBIRDBluetoothDeviceData(Model.IBS_TH)
    with pytest.raises(ValueError, match="not supported"):
        await other._async_idt_34c_b_write(b"\x04")  # noqa: SLF001


@pytest.mark.asyncio
async def test_idt_34c_b_sound() -> None:
    """Sound is 5a (on) or 11 (muted), reported with 0b/0c."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("0c11"))
    assert parser.settings.sound is False
    on_command(MagicMock(), bytearray.fromhex("0c5a"))  # a beeping real unit
    assert parser.settings.sound is True
    await parser.async_set_sound(True)
    await parser.async_set_sound(False)
    assert [w.hex() for w in writes] == ["0b5a0000000000", "0b110000000000"]


@pytest.mark.asyncio
async def test_idt_34c_b_backlight_brightness() -> None:
    """Brightness levels 1-99 are reported with 05/06 and set with 05."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("0632"))
    assert parser.settings.backlight_brightness == 50
    on_command(MagicMock(), bytearray.fromhex("0600"))  # out of range: ignored
    assert parser.settings.backlight_brightness == 50
    await parser.async_set_backlight_brightness(80)
    assert [w.hex() for w in writes] == ["05500000000000"]
    for level in (0, 100):  # the unit refuses both
        with pytest.raises(ValueError, match="Brightness"):
            await parser.async_set_backlight_brightness(level)


@pytest.mark.asyncio
async def test_idt_34c_b_backlight_timeout() -> None:
    """The backlight timeout is LE16 seconds, reported with 07/08, set with 07."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("080100"))  # captured
    assert parser.settings.backlight_timeout == 1
    await parser.async_set_backlight_timeout(300)
    assert [w.hex() for w in writes] == ["072c0100000000"]
    with pytest.raises(ValueError, match="Backlight"):
        await parser.async_set_backlight_timeout(0)


def test_idt_34c_b_firmware() -> None:
    """0f reports the firmware version as ASCII."""
    parser, _ = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("0f56312e332e32"))  # captured
    assert parser.settings.firmware == "V1.3.2"


@pytest.mark.asyncio
async def test_idt_34c_b_probe_alarms() -> None:
    """Probe alarms are °F x 10 with mode bits 0x10 (high) and 0x01 (low)."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    # probe 2: high 165.0 F and low 100.0 F both enabled
    on_command(MagicMock(), bytearray.fromhex("0202117206e8030000"))
    assert parser.settings.alarms[2] == IDT34cBProbeAlarm(low=100.0, high=165.0)
    on_command(MagicMock(), bytearray.fromhex("010110720600000000"))
    assert parser.settings.alarms[1] == IDT34cBProbeAlarm(low=None, high=165.0)
    await parser.async_set_probe_alarm(3, None, 165.2)
    await parser.async_set_probe_alarm(1, None, None)
    assert [w.hex() for w in writes] == [
        "010410740600000000",
        "010100000000000000",
    ]
    assert parser.settings.alarms[3] == IDT34cBProbeAlarm(low=None, high=165.2)
    with pytest.raises(ValueError, match="Probe"):
        await parser.async_set_probe_alarm(5, None, 160.0)


@pytest.mark.asyncio
async def test_idt_34c_b_alarm_repeat() -> None:
    """10 01 <minutes> repeats alarms, 10 11 sounds them once; 11 reports it."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("110101"))  # captured
    assert parser.settings.alarm_repeat == 1
    on_command(MagicMock(), bytearray.fromhex("111100"))  # captured
    assert parser.settings.alarm_repeat == 0
    await parser.async_set_alarm_repeat(5)
    await parser.async_set_alarm_repeat(0)
    assert [w.hex() for w in writes] == ["10010500000000", "10110000000000"]
    with pytest.raises(ValueError, match="repeat"):
        await parser.async_set_alarm_repeat(256)


@pytest.mark.asyncio
async def test_idt_34c_b_pre_alarms() -> None:
    """23 sets one probe's pre-alarm; the unit answers 24 for all probes."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    on_command(MagicMock(), bytearray.fromhex("240f3200000000000000"))  # captured
    assert parser.settings.pre_alarms == {1: 5.0, 2: 0.0, 3: 0.0, 4: 0.0}
    await parser.async_set_probe_pre_alarm(1, 5.0)
    assert [w.hex() for w in writes] == ["23013200000000000000"]
    with pytest.raises(ValueError, match="Pre-alarm"):
        await parser.async_set_probe_pre_alarm(1, -1.0)
    with pytest.raises(ValueError, match="Probe"):
        await parser.async_set_probe_pre_alarm(5, 5.0)


@pytest.mark.asyncio
async def test_idt_34c_b_stop_alarm() -> None:
    """Stopping an alarm sends 0d 3f, then 29 3f."""
    parser, writes = _connected_parser()
    with patch("inkbird_ble.parser.asyncio.sleep", AsyncMock()):
        await parser.async_stop_alarm()
    assert [w.hex() for w in writes] == ["0d3f0000000000", "293f0000000000"]


@pytest.mark.asyncio
async def test_idt_34c_b_stop_alarm_per_probe() -> None:
    """Single probes are selected with their bit, as in the alarm commands."""
    parser, writes = _connected_parser()
    with patch("inkbird_ble.parser.asyncio.sleep", AsyncMock()):
        await parser.async_stop_alarm([2])
        await parser.async_stop_alarm((1, 4))
    assert [w.hex() for w in writes] == [
        "0d020000000000",
        "29020000000000",
        "0d090000000000",
        "29090000000000",
    ]
    for probes in ([], [0], [5]):
        with pytest.raises(ValueError, match="Probe"):
            await parser.async_stop_alarm(probes)


@pytest.mark.asyncio
async def test_idt_34c_b_calibration() -> None:
    """Calibration is a signed °F x 10 byte per probe."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    # captured from a real unit: probe 1 +12.6 F, probe 2 -12.6 F
    on_command(MagicMock(), bytearray.fromhex("0a0f7e8200000000"))
    assert parser.settings.calibration == {1: 12.6, 2: -12.6, 3: 0.0, 4: 0.0}
    await parser.async_set_probe_calibration(1, 12.6)
    await parser.async_set_probe_calibration(2, -12.6)
    await parser.async_set_probe_calibration(4, 0.9)
    assert [w.hex() for w in writes] == [
        "09017e00000000",
        "09020082000000",
        "09080000000900",
    ]
    with pytest.raises(ValueError, match="Calibration"):
        await parser.async_set_probe_calibration(1, 12.7)
    with pytest.raises(ValueError, match="Probe"):
        await parser.async_set_probe_calibration(5, 0.0)


@pytest.mark.asyncio
async def test_idt_34c_b_timers() -> None:
    """Timers are 25 <bit (+0x80 count up)> <start LE32> <end LE32>, 27 cancels."""
    parser, writes = _connected_parser()
    on_command = parser._idt_34c_b_on_command  # noqa: SLF001
    # captured from a real unit: a 2 minute countdown on probe 1 ...
    on_command(MagicMock(), bytearray.fromhex("26012293376b9a93376b"))
    # ... and a count-up timer on probe 2
    on_command(MagicMock(), bytearray.fromhex("26822c93376b3ca1376b"))
    assert parser.settings.timers == {
        1: IDT34cBProbeTimer(0x6B379322, 0x6B37939A),
        2: IDT34cBProbeTimer(0x6B37932C, 0x6B37A13C, count_up=True),
    }
    on_command(MagicMock(), bytearray.fromhex("280100"))
    assert parser.settings.timers[1] is None
    with patch("inkbird_ble.parser.time.time", return_value=0x6B379322):
        await parser.async_start_probe_timer(1, 120)
        await parser.async_start_probe_timer(2, 3600, count_up=True)
    await parser.async_cancel_probe_timer(2)
    assert [w.hex() for w in writes] == [
        "25012293376b9a93376b",
        "25822293376b32a1376b",
        "270200",
    ]
    with pytest.raises(ValueError, match="Probe"):
        await parser.async_start_probe_timer(5, 60)


@pytest.mark.asyncio
async def test_idt_34c_b_logging() -> None:
    """Logging follows ff03 bit 42 and is switched with the clock sync."""
    parser, writes = _connected_parser()
    calls: list[None] = []
    parser.subscribe_settings(lambda: calls.append(None))
    on_status = parser._idt_34c_b_on_status  # noqa: SLF001
    on_status(MagicMock(), bytearray.fromhex("01010001400620"))  # captured, LOG on
    assert parser.settings.logging is True
    on_status(MagicMock(), bytearray.fromhex("01010001400620"))
    assert len(calls) == 1
    on_status(MagicMock(), bytearray.fromhex("01010001400220"))  # after time 0
    assert parser.settings.logging is False
    with patch("inkbird_ble.parser.time.time", return_value=0x6B379322):
        await parser.async_set_logging(False)
        await parser.async_set_logging(True)
    assert [w.hex() for w in writes] == ["19000000000000", "192293376b0000"]


@pytest.mark.asyncio
async def test_idt_34c_b_login_keeps_the_clock() -> None:
    """Logins leave the clock (and logging) alone unless logging was set."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    start_session = parser._async_idt_34c_b_start_session  # noqa: SLF001
    replies = {0xFB: "fb29720427dbb7", 0xFC: "fc00"}
    client, writes = _login_client(replies)
    with patch("inkbird_ble.parser.asyncio.sleep", AsyncMock()):
        await start_session(client)
    assert 0x19 not in [w[0] for w in writes]
    parser._idt_34c_b_logging = False  # noqa: SLF001
    client, writes = _login_client(replies)
    with patch("inkbird_ble.parser.asyncio.sleep", AsyncMock()):
        await start_session(client)
    assert "19000000000000" in [w.hex() for w in writes]


@pytest.mark.asyncio
async def test_idt_34c_b_pairing_required() -> None:
    """A refused login is reported; a pairing request then sends fd."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    calls: list[bool] = []
    parser.subscribe_settings(lambda: calls.append(parser.pairing_required))
    client, _ = _login_client({0xFB: "fb59162a364ecc"})
    start_session = parser._async_idt_34c_b_start_session  # noqa: SLF001
    with patch("inkbird_ble.parser.IDT_34C_B_LOGIN_TIMEOUT", 0.01):
        await start_session(client)
    assert parser.pairing_required is True
    assert parser.settings_available is False
    assert calls == [True]
    parser.request_pairing()
    client, writes = _login_client({0xFD: "fd"})  # captured from a real unit
    with patch("inkbird_ble.parser.asyncio.sleep", AsyncMock()):
        await start_session(client)
    assert writes[0] == bytes.fromhex("fd000000000000")
    assert 0xFB not in [w[0] for w in writes]
    assert parser.pairing_required is False
    assert parser.settings_available is True


@pytest.mark.asyncio
async def test_idt_34c_b_pairing_not_confirmed() -> None:
    """fd fe (refused) or no reply (button not pressed) keeps it unpaired."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    start_session = parser._async_idt_34c_b_start_session  # noqa: SLF001
    parser.request_pairing()
    client, _ = _login_client({0xFD: "fdfe"})  # captured from a logged-in unit
    await start_session(client)
    assert parser.settings_available is False
    client, _ = _login_client({})
    with patch("inkbird_ble.parser.IDT_34C_B_PAIR_TIMEOUT", 0.01):
        await start_session(client)
    assert parser.settings_available is False


@pytest.mark.asyncio
async def test_idt_34c_b_session_queries_settings() -> None:
    """After login the unit is asked for its settings; disconnect clears it."""
    parser = INKBIRDBluetoothDeviceData(Model.IDT_34C_B)
    callbacks: dict[str, Callable[[Any, bytes], None]] = {}
    writes: list[bytes] = []
    states: list[bool] = []
    parser.subscribe_settings(lambda: states.append(parser.settings_available))
    disconnected: list[Callable[[Any], None]] = []

    async def start_notify_mock(
        uuid: Any, callback: Callable[[Any, bytes], None]
    ) -> None:
        callbacks[str(uuid)] = callback

    async def write_mock(uuid: Any, data: bytes, **_: Any) -> None:
        writes.append(bytes(data))
        if data[0] == 0xFB:
            callbacks[str(uuid)](uuid, bytes.fromhex("fb29720427dbb7"))
        elif data[0] == 0xFC:
            callbacks[str(uuid)](uuid, bytes.fromhex("fc00"))
            disconnected[0](client)
        elif data[0] == 0x04:
            callbacks[str(uuid)](uuid, bytes.fromhex("0443"))

    client = MagicMock(
        start_notify=start_notify_mock,
        write_gatt_char=write_mock,
        read_gatt_char=AsyncMock(return_value=b"\x64"),
        set_disconnected_callback=disconnected.append,
    )

    with patch("inkbird_ble.parser.asyncio.sleep", AsyncMock()):
        await parser._async_notify_action(client)  # noqa: SLF001
    queries = [w.hex() for w in writes[2:]]
    assert [w[0] for w in writes[:2]] == [0xFB, 0xFC]
    assert "04000000000000" in queries
    assert "0c000000000000" in queries
    assert "06000000000000" in queries
    assert "08000000000000" in queries
    assert "0f000000000000" in queries
    assert "11000000000000" in queries
    assert "24000000000000" in queries
    assert {
        "02010000000000",
        "02020000000000",
        "02040000000000",
        "02080000000000",
        "0a0f0000000000",
    } <= set(queries)
    assert parser.settings.display_unit is Units.TEMP_CELSIUS
    assert states[0] is True
    assert states[-1] is False
    assert parser.settings_available is False
