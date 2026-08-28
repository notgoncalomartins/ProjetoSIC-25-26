"""BlueZ peripheral mode: advertising + local GATT server using dbus-python."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Callable, Deque, Dict, Optional

import dbus
import dbus.service
import dbus.mainloop.glib
from gi.repository import GLib

from .config import (
    SERVICE_UUID,
    CHAR_DEVICE_INFO_UUID,
    CHAR_NID_UUID,
    CHAR_HOP_COUNT_UUID,
    CHAR_DATA_UUID,
    CHAR_FRAME_OUT_UUID,
    ADV_COMPANY_ID,
    ADV_PAYLOAD_VERSION,
    GATT_MAX_CHUNK,
    PROTOCOL_VERSION,
)
from .fragment import fragment, Reassembler

logger = logging.getLogger(__name__)

BLUEZ_SERVICE_NAME = "org.bluez"
GATT_MANAGER_IFACE = "org.bluez.GattManager1"
LE_ADVERTISING_MANAGER_IFACE = "org.bluez.LEAdvertisingManager1"
DBUS_OM_IFACE = "org.freedesktop.DBus.ObjectManager"
DBUS_PROP_IFACE = "org.freedesktop.DBus.Properties"
GATT_SERVICE_IFACE = "org.bluez.GattService1"
GATT_CHRC_IFACE = "org.bluez.GattCharacteristic1"
LE_ADVERTISEMENT_IFACE = "org.bluez.LEAdvertisement1"
DEVICE_IFACE = "org.bluez.Device1"

APP_PATH = "/com/projetosic/app"
ADV_PATH = "/com/projetosic/adv0"
SERVICE_PATH = "/com/projetosic/service0"


def _device_path_to_address(path: str) -> str:
    if "/dev_" not in path:
        return path
    return path.split("/dev_")[-1].replace("_", ":")


def _address_to_device_path(adapter_path: Optional[str], address: str) -> Optional[str]:
    if not adapter_path or not address:
        return None
    return f"{adapter_path}/dev_{address.replace(':', '_')}"


class InvalidArgsException(dbus.exceptions.DBusException):
    _dbus_error_name = "org.freedesktop.DBus.Error.InvalidArgs"


class NotSupportedException(dbus.exceptions.DBusException):
    _dbus_error_name = "org.bluez.Error.NotSupported"


class Advertisement(dbus.service.Object):
    def __init__(self, bus, path, nid: bytes, role: int, hopcount_provider: Callable[[], int]):
        self._path = path
        self._nid = nid
        self._role = role
        self._hopcount_provider = hopcount_provider
        dbus.service.Object.__init__(self, bus, path)

    def get_properties(self):
        hop = self._hopcount_provider()
        # Full NID (16 bytes) + hopcount + role + version = 19 bytes
        # ServiceUUID is omitted to fit in advertising packet (31 bytes limit)
        # Clients can discover ServiceUUID via GATT after connecting
        payload = self._nid + bytes([hop & 0xFF, self._role, ADV_PAYLOAD_VERSION])
        
        return {
            LE_ADVERTISEMENT_IFACE: {
                "Type": "peripheral",
                "ManufacturerData": dbus.Dictionary(
                    {dbus.UInt16(ADV_COMPANY_ID): dbus.Array(payload, signature="y")},
                    signature="qv"
                ),
            }
        }

    def get_path(self):
        return dbus.ObjectPath(self._path)

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != LE_ADVERTISEMENT_IFACE:
            raise InvalidArgsException()
        return self.get_properties()[LE_ADVERTISEMENT_IFACE]

    @dbus.service.method(LE_ADVERTISEMENT_IFACE, in_signature="", out_signature="")
    def Release(self):
        logger.info("Advertisement released")


class GattService(dbus.service.Object):
    PATH_BASE = SERVICE_PATH

    def __init__(self, bus, index, uuid, primary):
        self.path = self.PATH_BASE + str(index) if index > 0 else self.PATH_BASE
        self.bus = bus
        self.uuid = uuid
        self.primary = primary
        self.characteristics = []
        dbus.service.Object.__init__(self, bus, self.path)

    def get_properties(self):
        return {
            GATT_SERVICE_IFACE: {
                "UUID": self.uuid,
                "Primary": self.primary,
                "Characteristics": dbus.Array(
                    self.get_characteristic_paths(),
                    signature="o"
                ),
            }
        }

    def get_path(self):
        return dbus.ObjectPath(self.path)

    def add_characteristic(self, characteristic):
        self.characteristics.append(characteristic)

    def get_characteristic_paths(self):
        return [chrc.get_path() for chrc in self.characteristics]

    def get_characteristics(self):
        return self.characteristics

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != GATT_SERVICE_IFACE:
            raise InvalidArgsException()
        return self.get_properties()[GATT_SERVICE_IFACE]


class GattCharacteristic(dbus.service.Object):
    def __init__(self, bus, index, uuid, flags, service):
        self.path = service.path + "/char" + str(index)
        self.bus = bus
        self.uuid = uuid
        self.service = service
        self.flags = flags
        dbus.service.Object.__init__(self, bus, self.path)

    def get_properties(self):
        return {
            GATT_CHRC_IFACE: {
                "Service": self.service.get_path(),
                "UUID": self.uuid,
                "Flags": dbus.Array(self.flags, signature="s"),
            }
        }

    def get_path(self):
        return dbus.ObjectPath(self.path)

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != GATT_CHRC_IFACE:
            raise InvalidArgsException()
        return self.get_properties()[GATT_CHRC_IFACE]

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="a{sv}", out_signature="ay")
    def ReadValue(self, options):
        raise NotSupportedException()

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="aya{sv}", out_signature="")
    def WriteValue(self, value, options):
        raise NotSupportedException()

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="", out_signature="")
    def StartNotify(self):
        pass

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="", out_signature="")
    def StopNotify(self):
        pass


class DeviceInfoCharacteristic(GattCharacteristic):
    def __init__(self, bus, index, service, nid, role, hopcount_provider):
        super().__init__(bus, index, CHAR_DEVICE_INFO_UUID, ["read"], service)
        self._nid = nid
        self._role = role
        self._hopcount_provider = hopcount_provider

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="a{sv}", out_signature="ay")
    def ReadValue(self, options):
        hop = self._hopcount_provider()
        payload = self._nid + bytes([self._role, hop & 0xFF, PROTOCOL_VERSION, 0])
        return dbus.Array(payload, signature="y")


class NIDCharacteristic(GattCharacteristic):
    def __init__(self, bus, index, service, nid):
        super().__init__(bus, index, CHAR_NID_UUID, ["read"], service)
        self._nid = nid

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="a{sv}", out_signature="ay")
    def ReadValue(self, options):
        return dbus.Array(self._nid, signature="y")


class HopCountCharacteristic(GattCharacteristic):
    def __init__(self, bus, index, service, hopcount_provider):
        super().__init__(bus, index, CHAR_HOP_COUNT_UUID, ["read"], service)
        self._hopcount_provider = hopcount_provider

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="a{sv}", out_signature="ay")
    def ReadValue(self, options):
        return dbus.Array([self._hopcount_provider() & 0xFF], signature="y")


class FrameInCharacteristic(GattCharacteristic):
    def __init__(self, bus, index, service, on_frame, on_connect, reassemblers):
        super().__init__(bus, index, CHAR_DATA_UUID, ["write", "write-without-response"], service)
        self._on_frame = on_frame
        self._on_connect = on_connect
        self._reassemblers = reassemblers

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="aya{sv}", out_signature="")
    def WriteValue(self, value, options):
        device = options.get("device")
        device_path = str(device) if device else None
        address = _device_path_to_address(device_path) if device_path else "unknown"
        self._on_connect(address, device_path)

        data = bytes(value)
        reassembler = self._reassemblers.setdefault(address, Reassembler())
        try:
            assembled = reassembler.add_fragment(data)
        except Exception:
            logger.debug("Fragment parse failed from %s", address, exc_info=True)
            return

        if assembled is not None:
            self._on_frame(address, assembled)


class FrameOutCharacteristic(GattCharacteristic):
    def __init__(self, bus, index, service, out_queues, on_connect):
        super().__init__(bus, index, CHAR_FRAME_OUT_UUID, ["read"], service)
        self._out_queues = out_queues
        self._on_connect = on_connect

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="a{sv}", out_signature="ay")
    def ReadValue(self, options):
        device = options.get("device")
        device_path = str(device) if device else None
        address = _device_path_to_address(device_path) if device_path else "unknown"
        self._on_connect(address, device_path)

        queue = self._out_queues.setdefault(address, deque())
        if not queue:
            logger.debug(f"[PERIPHERAL] FrameOut read from {address}: queue empty")
            return dbus.Array([], signature="y")
        data = queue.popleft()
        logger.info(f"[PERIPHERAL] FrameOut read from {address}: returning {len(data)} bytes, queue size now: {len(queue)}")
        return dbus.Array(data, signature="y")


class Application(dbus.service.Object):
    def __init__(self, bus):
        self.path = APP_PATH
        self.services = []
        dbus.service.Object.__init__(self, bus, self.path)

    def get_path(self):
        return dbus.ObjectPath(self.path)

    def add_service(self, service):
        self.services.append(service)

    @dbus.service.method(DBUS_OM_IFACE, out_signature="a{oa{sa{sv}}}")
    def GetManagedObjects(self):
        response = {}
        for service in self.services:
            response[service.get_path()] = service.get_properties()
            for chrc in service.get_characteristics():
                response[chrc.get_path()] = chrc.get_properties()
        return response


class BluezPeripheralServer:
    def __init__(self, nid, role, hopcount_provider, on_frame, on_connect, on_disconnect, adapter_id=None):
        self._nid = nid
        self._role = role
        self._hopcount_provider = hopcount_provider
        self._on_frame = on_frame
        self._on_connect = on_connect
        self._on_disconnect = on_disconnect
        self._adapter_id = adapter_id  # e.g., 'hci0', 'hci1'

        self._bus = None
        self._mainloop = None
        self._thread = None
        self._adapter_path = None
        self._adv_registered = False
        self._gatt_registered = False
        self._pending_adv_update = False
        self._out_queues: Dict[str, Deque] = {}
        self._reassemblers: Dict[str, Reassembler] = {}
        self._connected: Dict[str, float] = {}
        self._device_paths: Dict[str, str] = {}
        
        # D-Bus objects
        self._app = None
        self._service = None
        self._advertisement = None
        self._characteristics = []

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self):
        if self._mainloop:
            self._mainloop.quit()

    def enqueue(self, address, data):
        # IMPORTANT: `TransportManager.send_data()` already fragments the frame into
        # GATT-sized chunks before calling into the peripheral.
        # Re-fragmenting here would corrupt the fragment format and break reassembly
        # on the central side (e.g., during AUTH handshake).
        queue = self._out_queues.setdefault(address, deque())
        if not isinstance(data, bytes):
            data = bytes(data)
        queue.append(data)
        logger.info(
            f"[PERIPHERAL] Enqueued 1 chunk ({len(data)} bytes) for {address}, queue size now: {len(queue)}"
        )

    def update_advertisement(self) -> None:
        if not self._mainloop or not self._adv_registered:
            self._pending_adv_update = True
            return
        GLib.idle_add(self._refresh_advertisement)

    def disconnect(self, address: str) -> bool:
        device_path = self._device_paths.get(address) or _address_to_device_path(self._adapter_path, address)
        had_state = address in self._connected or address in self._device_paths
        self._connected.pop(address, None)
        self._out_queues.pop(address, None)
        self._reassemblers.pop(address, None)
        self._device_paths.pop(address, None)
        if had_state:
            self._on_disconnect(address)

        if not self._bus or not device_path:
            return had_state

        GLib.idle_add(self._disconnect_device, device_path)
        return had_state

    def _run_loop(self):
        dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
        self._bus = dbus.SystemBus()
        
        self._adapter_path = self._find_adapter()
        if not self._adapter_path:
            logger.error("No BLE adapter found")
            return

        self._setup_gatt()
        self._setup_advertisement()
        
        # Start cleanup task
        GLib.timeout_add_seconds(30, self._cleanup_task)
        
        self._mainloop = GLib.MainLoop()
        self._mainloop.run()

    def _find_adapter(self):
        remote_om = dbus.Interface(
            self._bus.get_object(BLUEZ_SERVICE_NAME, "/"),
            DBUS_OM_IFACE
        )
        objects = remote_om.GetManagedObjects()
        
        # If adapter_id specified, find that specific adapter
        if self._adapter_id:
            for path, ifaces in objects.items():
                if LE_ADVERTISING_MANAGER_IFACE in ifaces and GATT_MANAGER_IFACE in ifaces:
                    # Check if path ends with the adapter id (e.g., /org/bluez/hci0)
                    if path.endswith(f"/{self._adapter_id}"):
                        logger.info(f"Using specified adapter: {path}")
                        return path
            logger.error(f"Specified adapter '{self._adapter_id}' not found")
            return None
        
        # Otherwise, use first available adapter
        for path, ifaces in objects.items():
            if LE_ADVERTISING_MANAGER_IFACE in ifaces and GATT_MANAGER_IFACE in ifaces:
                logger.info(f"Using adapter: {path}")
                return path
        return None

    def _setup_gatt(self):
        self._app = Application(self._bus)
        self._service = GattService(self._bus, 0, SERVICE_UUID, True)
        
        # Create characteristics
        char0 = DeviceInfoCharacteristic(self._bus, 0, self._service, self._nid, self._role, self._hopcount_provider)
        char1 = NIDCharacteristic(self._bus, 1, self._service, self._nid)
        char2 = HopCountCharacteristic(self._bus, 2, self._service, self._hopcount_provider)
        char3 = FrameInCharacteristic(self._bus, 3, self._service, self._handle_frame, self._handle_connect, self._reassemblers)
        char4 = FrameOutCharacteristic(self._bus, 4, self._service, self._out_queues, self._handle_connect)
        
        for char in [char0, char1, char2, char3, char4]:
            self._service.add_characteristic(char)
            self._characteristics.append(char)
        
        self._app.add_service(self._service)

        # Register GATT application
        gatt_manager = dbus.Interface(
            self._bus.get_object(BLUEZ_SERVICE_NAME, self._adapter_path),
            GATT_MANAGER_IFACE
        )

        gatt_manager.RegisterApplication(
            self._app.get_path(),
            {},
            reply_handler=self._gatt_register_success,
            error_handler=self._gatt_register_error
        )

    def _setup_advertisement(self):
        self._advertisement = Advertisement(
            self._bus, ADV_PATH, self._nid, self._role, self._hopcount_provider
        )

        adv_manager = dbus.Interface(
            self._bus.get_object(BLUEZ_SERVICE_NAME, self._adapter_path),
            LE_ADVERTISING_MANAGER_IFACE
        )

        adv_manager.RegisterAdvertisement(
            self._advertisement.get_path(),
            {},
            reply_handler=self._adv_register_success,
            error_handler=self._adv_register_error
        )

    def _gatt_register_success(self):
        logger.info("GATT application registered")
        self._gatt_registered = True

    def _gatt_register_error(self, error):
        logger.error("Failed to register GATT application: %s", error)

    def _adv_register_success(self):
        logger.info("Advertisement registered")
        self._adv_registered = True
        if self._pending_adv_update:
            self._pending_adv_update = False
            self._refresh_advertisement()

    def _adv_register_error(self, error):
        logger.error("Failed to register advertisement: %s", error)

    def _refresh_advertisement(self) -> bool:
        if not self._adapter_path:
            return False
        
        adv_manager = dbus.Interface(
            self._bus.get_object(BLUEZ_SERVICE_NAME, self._adapter_path),
            LE_ADVERTISING_MANAGER_IFACE
        )

        try:
            adv_manager.UnregisterAdvertisement(self._advertisement.get_path())
        except Exception:
            logger.debug("Failed to unregister advertisement", exc_info=True)

        try:
            adv_manager.RegisterAdvertisement(
                self._advertisement.get_path(),
                {},
                reply_handler=lambda: logger.debug("Advertisement re-registered"),
                error_handler=lambda e: logger.warning("Failed to re-register advertisement: %s", e)
            )
        except Exception:
            logger.warning("Failed to register advertisement", exc_info=True)
        
        return False  # Don't repeat

    def _disconnect_device(self, device_path: str) -> bool:
        try:
            device = dbus.Interface(
                self._bus.get_object(BLUEZ_SERVICE_NAME, device_path),
                DEVICE_IFACE
            )
            device.Disconnect()
        except Exception:
            logger.debug("Device disconnect failed for %s", device_path, exc_info=True)
        return False  # Don't repeat

    def _handle_frame(self, address: str, data: bytes):
        logger.info(f"[PERIPHERAL] Received frame from {address}, {len(data)} bytes")
        self._on_frame(address, data)

    def _handle_connect(self, address: str, device_path: Optional[str]):
        logger.info(f"[PERIPHERAL] Connection from {address} (path: {device_path})")
        self._connected[address] = time.time()
        if device_path:
            self._device_paths[address] = device_path
        self._on_connect(address)

    def _cleanup_task(self) -> bool:
        now = time.time()
        for addr, ts in list(self._connected.items()):
            if now - ts > 30:
                self._connected.pop(addr, None)
                self._out_queues.pop(addr, None)
                self._reassemblers.pop(addr, None)
                self._device_paths.pop(addr, None)
                self._on_disconnect(addr)
        return True  # Keep repeating
