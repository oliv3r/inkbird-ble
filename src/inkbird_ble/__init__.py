"""Parser for Inkbird BLE advertisements."""

from __future__ import annotations

from sensor_state_data import (
    DeviceClass,
    DeviceKey,
    SensorDescription,
    SensorDeviceInfo,
    SensorUpdate,
    SensorValue,
    Units,
)

from .parser import (
    IDT34cBProbeAlarm,
    IDT34cBProbeTimer,
    IDT34cBSettings,
    INKBIRDBluetoothDeviceData,
    INKBIRDNotConnectedError,
    Model,
)

__version__ = "1.7.1"

__all__ = [
    "DeviceClass",
    "DeviceKey",
    "IDT34cBProbeAlarm",
    "IDT34cBProbeTimer",
    "IDT34cBSettings",
    "INKBIRDBluetoothDeviceData",
    "INKBIRDNotConnectedError",
    "Model",
    "SensorDescription",
    "SensorDeviceInfo",
    "SensorUpdate",
    "SensorValue",
    "Units",
]
