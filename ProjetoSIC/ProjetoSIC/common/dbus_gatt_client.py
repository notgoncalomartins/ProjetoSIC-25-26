"""
DBus GATT Client for connecting to BlueZ peripheral GATT servers.
Fallback when SimplePyBLE fails to connect to BlueZ-based peripherals.
"""
import logging
import time
import dbus
from typing import Optional, Dict
from .config import (
    CHAR_DATA_UUID,
    CHAR_FRAME_OUT_UUID,
    CHAR_NID_UUID,
    CHAR_HOP_COUNT_UUID,
    CHAR_DEVICE_INFO_UUID,
)

logger = logging.getLogger(__name__)


class NotConnectedError(RuntimeError):
    """Raised when BlueZ reports the device is not connected."""



def normalize_uuid(uuid: str) -> str:
    """Normalize UUID to standard format with hyphens."""
    uuid = uuid.lower().replace("-", "")
    if len(uuid) == 32:
        return f"{uuid[0:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:32]}"
    return uuid


class DbusGattClient:
    """DBus-based GATT client for BlueZ peripheral servers."""

    def __init__(self, address: str):
        self.address = address
        self.device_path = None
        self.bus = dbus.SystemBus()
        self.chars: Dict[str, str] = {}  # uuid -> dbus path

    def connect(self) -> bool:
        """Connect to device and discover characteristics."""
        try:
            # Convert MAC to DBus path format
            addr_formatted = self.address.replace(":", "_")
            # Try to find device on any adapter
            manager = dbus.Interface(
                self.bus.get_object("org.bluez", "/"),
                "org.freedesktop.DBus.ObjectManager"
            )
            objects = manager.GetManagedObjects()
            
            for path, ifaces in objects.items():
                if "org.bluez.Device1" in ifaces:
                    device_addr = ifaces["org.bluez.Device1"].get("Address", "")
                    if device_addr == self.address:
                        self.device_path = path
                        break
            
            if not self.device_path:
                logger.error(f"Device {self.address} not found in BlueZ")
                return False

            # Connect to device
            device = dbus.Interface(
                self.bus.get_object("org.bluez", self.device_path),
                "org.bluez.Device1"
            )
            
            if not device.Get("org.bluez.Device1", "Connected", dbus_interface="org.freedesktop.DBus.Properties"):
                device.Connect()
                # Wait for connection
                for _ in range(20):
                    time.sleep(0.5)
                    if device.Get("org.bluez.Device1", "Connected", dbus_interface="org.freedesktop.DBus.Properties"):
                        break

            # Wait for services to be resolved
            for _ in range(30):
                time.sleep(0.5)
                if device.Get("org.bluez.Device1", "ServicesResolved", dbus_interface="org.freedesktop.DBus.Properties"):
                    break
            
            # Additional wait for characteristics
            time.sleep(2)
            
            # Discover characteristics
            self._discover_characteristics()
            
            return len(self.chars) > 0

        except Exception as e:
            logger.error(f"Failed to connect via DBus: {e}")
            return False

    def is_connected(self) -> bool:
        """Return BlueZ connection state (best-effort)."""
        if not self.device_path:
            return False
        try:
            props = dbus.Interface(
                self.bus.get_object("org.bluez", self.device_path),
                "org.freedesktop.DBus.Properties",
            )
            return bool(props.Get("org.bluez.Device1", "Connected"))
        except Exception:
            return False

    def _discover_characteristics(self):
        """Discover GATT characteristics."""
        try:
            manager = dbus.Interface(
                self.bus.get_object("org.bluez", "/"),
                "org.freedesktop.DBus.ObjectManager"
            )
            
            # Target UUIDs
            target_uuids = {
                normalize_uuid(CHAR_DATA_UUID),
                normalize_uuid(CHAR_FRAME_OUT_UUID),
                normalize_uuid(CHAR_NID_UUID),
                normalize_uuid(CHAR_HOP_COUNT_UUID),
                normalize_uuid(CHAR_DEVICE_INFO_UUID),
            }
            
            for path, ifaces in manager.GetManagedObjects().items():
                if "org.bluez.GattCharacteristic1" not in ifaces:
                    continue
                
                # Check if belongs to our device
                if not path.startswith(self.device_path):
                    continue
                
                props = ifaces["org.bluez.GattCharacteristic1"]
                uuid = normalize_uuid(str(props.get("UUID", "")))
                
                if uuid in target_uuids:
                    self.chars[uuid] = path
                    logger.info(f"Registered characteristic: {uuid}")
            
            logger.info(f"Discovered {len(self.chars)} target characteristics")
            
        except Exception as e:
            logger.error(f"Failed to discover characteristics: {e}", exc_info=True)

    def read(self, char_uuid: str) -> Optional[bytes]:
        """Read from a characteristic."""
        char_uuid_norm = normalize_uuid(char_uuid)
        if char_uuid_norm not in self.chars:
            logger.warning(f"Characteristic {char_uuid} not found")
            return None
        
        try:
            char = dbus.Interface(
                self.bus.get_object("org.bluez", self.chars[char_uuid_norm]),
                "org.bluez.GattCharacteristic1"
            )
            value = char.ReadValue({})
            return bytes(value)
        except dbus.DBusException as e:
            # BlueZ commonly returns org.bluez.Error.Failed: Not connected
            name = getattr(e, "get_dbus_name", lambda: "")()
            msg = str(e)
            if name == "org.bluez.Error.Failed" and "Not connected" in msg:
                raise NotConnectedError(msg)
            logger.error(f"Failed to read {char_uuid_norm}: {e}")
            return None
        except Exception as e:
            logger.error(f"Failed to read {char_uuid_norm}: {e}")
            return None

    def write(self, char_uuid: str, data: bytes) -> bool:
        """Write to a characteristic."""
        char_uuid_norm = normalize_uuid(char_uuid)
        if char_uuid_norm not in self.chars:
            logger.warning(f"Characteristic {char_uuid} not found")
            return False
        
        try:
            char = dbus.Interface(
                self.bus.get_object("org.bluez", self.chars[char_uuid_norm]),
                "org.bluez.GattCharacteristic1"
            )
            char.WriteValue(list(data), {})
            return True
        except dbus.DBusException as e:
            name = getattr(e, "get_dbus_name", lambda: "")()
            msg = str(e)
            if name == "org.bluez.Error.Failed" and "Not connected" in msg:
                raise NotConnectedError(msg)
            logger.error(f"Failed to write to {char_uuid_norm}: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to write to {char_uuid_norm}: {e}")
            return False

    def disconnect(self):
        """Disconnect from device."""
        if self.device_path:
            try:
                device = dbus.Interface(
                    self.bus.get_object("org.bluez", self.device_path),
                    "org.bluez.Device1"
                )
                device.Disconnect()
            except Exception as e:
                logger.debug(f"Disconnect error: {e}")
