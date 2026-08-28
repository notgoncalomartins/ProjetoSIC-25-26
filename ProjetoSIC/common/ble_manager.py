"""
BLE Manager - Base class for Bluetooth Low Energy management.
"""

from __future__ import annotations

import logging
import struct
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable, Any
from datetime import datetime

try:
    import simplepyble
except Exception:
    simplepyble = None

try:
    from .dbus_gatt_client import DbusGattClient
except Exception:
    DbusGattClient = None

try:
    from .dbus_gatt_client import NotConnectedError
except Exception:
    NotConnectedError = None

from .config import (
    SERVICE_UUID,
    CHAR_NID_UUID,
    CHAR_HOP_COUNT_UUID,
    CHAR_DATA_UUID,
    CHAR_DEVICE_INFO_UUID,
    CHAR_FRAME_OUT_UUID,
    SCAN_TIMEOUT,
    NID_SIZE,
    HOP_COUNT_DISCONNECTED,
    ConnectionState,
    nid_to_hex,
    ADV_COMPANY_ID,
    ADV_PAYLOAD_VERSION,
)

logger = logging.getLogger(__name__)


@dataclass
class PeerDevice:
    """Represents a peer device in the network."""
    address: str
    nid: Optional[bytes] = None
    hop_count: int = HOP_COUNT_DISCONNECTED
    rssi: int = 0
    peripheral: Optional[Any] = None
    dbus_client: Optional[Any] = None  # DbusGattClient instance
    state: str = ConnectionState.DISCONNECTED
    is_uplink: bool = False
    is_downlink: bool = False
    last_seen: datetime = field(default_factory=datetime.now)
    messages_routed: int = 0
    connection_id: int = 0

    def __hash__(self):
        return hash(self.address)

    @property
    def nid_hex(self) -> str:
        if self.nid:
            return nid_to_hex(self.nid)
        return "unknown"


@dataclass
class DiscoveredDevice:
    """Represents a device discovered during scanning."""
    address: str
    name: Optional[str]
    rssi: int
    hop_count: int = HOP_COUNT_DISCONNECTED
    nid: Optional[bytes] = None
    role: Optional[int] = None
    peripheral: Optional[Any] = None

    @property
    def nid_hex(self) -> str:
        if self.nid:
            return nid_to_hex(self.nid)
        return "unknown"


class BLEManager(ABC):
    """Abstract base class for BLE management using SimpleBLE."""

    def __init__(self, nid: bytes, adapter_id: Optional[str] = None):
        if len(nid) != NID_SIZE:
            raise ValueError(f"NID must be {NID_SIZE} bytes")
        
        self.nid = nid
        self.peers: Dict[str, PeerDevice] = {}
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._running = False
        self._conn_counter = 0
        self._poll_threads: Dict[str, threading.Thread] = {}
        
        if simplepyble is None:
            raise RuntimeError("simplepyble is not installed; cannot use BLE transport")

        # Get available adapters
        adapters = simplepyble.Adapter.get_adapters()
        if not adapters:
            raise RuntimeError("No Bluetooth adapters found!")

        # Select adapter by identifier (e.g., 'hci0', 'hci1') or use first one
        self._adapter = None
        if adapter_id:
            for adapter in adapters:
                if adapter.identifier() == adapter_id or adapter.address().lower() == adapter_id.lower():
                    self._adapter = adapter
                    break
            if self._adapter is None:
                available = [f"{a.identifier()} [{a.address()}]" for a in adapters]
                raise RuntimeError(f"Adapter '{adapter_id}' not found. Available: {available}")
        else:
            self._adapter = adapters[0]
        logger.info(f"Using adapter: {self._adapter.identifier()} [{self._adapter.address()}]")
        
        # Callbacks
        self._on_device_discovered: Optional[Callable] = None
        self._on_connection_established: Optional[Callable] = None
        self._on_connection_lost: Optional[Callable] = None
        self._on_data_received: Optional[Callable] = None

        logger.info(f"BLE Manager initialized with NID: {nid_to_hex(nid)}")

    @property
    def nid_hex(self) -> str:
        return nid_to_hex(self.nid)

    @property
    def adapter(self) -> simplepyble.Adapter:
        return self._adapter

    def on_device_discovered(self, callback: Callable):
        self._on_device_discovered = callback

    def on_connection_established(self, callback: Callable):
        self._on_connection_established = callback

    def on_connection_lost(self, callback: Callable):
        self._on_connection_lost = callback

    def on_data_received(self, callback: Callable):
        self._on_data_received = callback

    def scan_for_devices(self, timeout_ms: int = None) -> List[DiscoveredDevice]:
        """Scan for nearby BLE devices."""
        if timeout_ms is None:
            timeout_ms = int(SCAN_TIMEOUT * 1000)
        
        logger.info(f"Scanning for {timeout_ms}ms...")
        self.discovered_devices.clear()

        self._adapter.scan_for(timeout_ms)
        peripherals = self._adapter.scan_get_results()
        
        for peripheral in peripherals:
            nid = None
            hop_count = HOP_COUNT_DISCONNECTED
            role = None
            
            # Try to get manufacturer data
            mfr_data = peripheral.manufacturer_data()
            if mfr_data:
                for company_id, data in mfr_data.items():
                    if len(data) >= NID_SIZE + 3:
                        nid = bytes(data[:NID_SIZE])
                        hop_count = struct.unpack('b', bytes([data[NID_SIZE]]))[0]
                        if company_id == ADV_COMPANY_ID:
                            role = int(data[NID_SIZE + 1])
                            adv_version = int(data[NID_SIZE + 2])
                            if adv_version != ADV_PAYLOAD_VERSION:
                                logger.debug("Unknown adv payload version: %s", adv_version)
                        break
                    if len(data) >= NID_SIZE + 1:
                        nid = bytes(data[:NID_SIZE])
                        hop_count = struct.unpack('b', bytes([data[NID_SIZE]]))[0]
                        break

            discovered = DiscoveredDevice(
                address=peripheral.address(),
                name=peripheral.identifier(),
                rssi=peripheral.rssi(),
                hop_count=hop_count,
                nid=nid,
                role=role,
                peripheral=peripheral
            )
            
            self.discovered_devices[peripheral.address()] = discovered
            logger.debug(f"Found: {peripheral.address()} RSSI: {discovered.rssi}")
            
            if self._on_device_discovered:
                self._on_device_discovered(discovered)

        logger.info(f"Scan complete. Found {len(self.discovered_devices)} device(s).")
        return list(self.discovered_devices.values())

    def get_best_uplink_candidate(self) -> Optional[DiscoveredDevice]:
        """Find the best uplink candidate (lowest hop count >= 0)."""
        candidates = [d for d in self.discovered_devices.values() if d.hop_count >= 0]
        if not candidates:
            return None
        candidates.sort(key=lambda d: (d.hop_count, -d.rssi))
        return candidates[0]

    def connect_to_device(self, address: str) -> Optional[PeerDevice]:
        """Establish a BLE connection to a device."""
        logger.info(f"Connecting to {address}...")

        if address in self.peers and self.peers[address].state == ConnectionState.CONNECTED:
            logger.warning(f"Already connected to {address}")
            return self.peers[address]

        try:
            if address not in self.discovered_devices:
                logger.error(f"Device {address} not found. Run scan first.")
                return None
            
            peripheral = self.discovered_devices[address].peripheral
            if not peripheral:
                logger.error(f"No peripheral for {address}")
                return None

            peer: Optional[PeerDevice] = None

            # Try SimplePyBLE first, but validate GATT access. If GATT reads fail against
            # BlueZ-based peripherals, fall back to DBus.
            try:
                peripheral.connect()
                if not peripheral.is_connected():
                    raise RuntimeError("SimplePyBLE connection failed")

                # Probe a mandatory characteristic to ensure this isn't a "connected but unusable" link.
                info_bytes = peripheral.read(SERVICE_UUID, CHAR_DEVICE_INFO_UUID)
                if not info_bytes or len(info_bytes) < (NID_SIZE + 2):
                    raise RuntimeError("SimplePyBLE GATT probe failed")

                logger.info(f"Connected via SimplePyBLE to {address}")

                self._conn_counter += 1
                peer = PeerDevice(
                    address=address,
                    peripheral=peripheral,
                    state=ConnectionState.CONNECTED,
                    last_seen=datetime.now(),
                    nid=self.discovered_devices[address].nid,
                    hop_count=self.discovered_devices[address].hop_count,
                    connection_id=self._conn_counter,
                )
                self.peers[address] = peer

                # Parse device info format: nid (16) + role (1) + hop (1) + ...
                try:
                    b = bytes(info_bytes)
                    peer.nid = b[:NID_SIZE]
                    hop_byte = b[NID_SIZE + 1]
                    peer.hop_count = struct.unpack('b', bytes([hop_byte]))[0]
                except Exception:
                    logger.debug("Failed to parse DeviceInfo via SimplePyBLE", exc_info=True)

                # Subscribe to data notifications if supported.
                try:
                    if hasattr(peripheral, "notify"):
                        def _notify_callback(data: bytes, _peer=peer):
                            if self._on_data_received:
                                self._on_data_received(_peer, data)
                        peripheral.notify(SERVICE_UUID, CHAR_FRAME_OUT_UUID, _notify_callback)
                except Exception:
                    logger.debug("GATT notify setup failed", exc_info=True)
                    self._start_polling(peer)
                else:
                    self._start_polling(peer)

                if self._on_connection_established:
                    self._on_connection_established(peer)
                return peer

            except Exception as e:
                logger.warning(f"SimplePyBLE connection unusable: {e}, trying DBus...")

                # Disconnect SimplePyBLE if partially connected
                try:
                    if hasattr(peripheral, "is_connected") and peripheral.is_connected():
                        peripheral.disconnect()
                    time.sleep(0.5)
                except Exception:
                    logger.debug("SimplePyBLE disconnect after failure", exc_info=True)

                # Try DBus fallback
                if not DbusGattClient:
                    logger.error("DBus GATT client not available")
                    return None

                logger.info("Attempting DBus GATT connection...")
                dbus_client = DbusGattClient(address)
                if not dbus_client.connect():
                    logger.error("DBus connection also failed")
                    return None

                logger.info(f"Connected via DBus to {address}")
                self._conn_counter += 1
                peer = PeerDevice(
                    address=address,
                    peripheral=None,
                    dbus_client=dbus_client,
                    state=ConnectionState.CONNECTED,
                    last_seen=datetime.now(),
                    nid=self.discovered_devices[address].nid,
                    hop_count=self.discovered_devices[address].hop_count,
                    connection_id=self._conn_counter,
                )
                self.peers[address] = peer

                # Read device info via DBus
                info_bytes = dbus_client.read(CHAR_DEVICE_INFO_UUID)
                if info_bytes and len(info_bytes) >= (NID_SIZE + 2):
                    b = bytes(info_bytes)
                    peer.nid = b[:NID_SIZE]
                    hop_byte = b[NID_SIZE + 1]
                    peer.hop_count = struct.unpack('b', bytes([hop_byte]))[0]

                # Start polling for incoming data (DBus doesn't support notifications)
                self._start_polling(peer)

                if self._on_connection_established:
                    self._on_connection_established(peer)
                return peer

            # (Unreachable) Legacy code path removed.

        except Exception as e:
            logger.error(f"Connection failed: {e}")
            return None

    def disconnect_from_device(self, address: str) -> bool:
        """Disconnect from a device."""
        if address not in self.peers:
            return False

        peer = self.peers[address]
        logger.info(f"Disconnecting from {address}")

        try:
            if peer.peripheral and peer.peripheral.is_connected():
                peer.peripheral.disconnect()

            if peer.dbus_client:
                try:
                    peer.dbus_client.disconnect()
                except Exception:
                    logger.debug("DBus disconnect failed for %s", address, exc_info=True)
            
            peer.state = ConnectionState.DISCONNECTED
            
            if self._on_connection_lost:
                self._on_connection_lost(peer)

            if address in self._poll_threads:
                del self._poll_threads[address]
            
            del self.peers[address]
            return True

        except Exception as e:
            logger.error(f"Disconnect error: {e}")
            return False

    def disconnect_all(self):
        """Disconnect from all devices."""
        for address in list(self.peers.keys()):
            self.disconnect_from_device(address)

    def _start_polling(self, peer: PeerDevice) -> None:
        if peer.address in self._poll_threads:
            logger.info(f"Polling already started for {peer.address}")
            return

        logger.info(f"[BLE_MGR] Preparing to start polling for {peer.address}, has dbus_client: {peer.dbus_client is not None}")

        def _poll():
            # Poll using DBus client if available
            if peer.dbus_client:
                logger.info(f"[POLL] Starting DBus polling thread for {peer.address}")
                poll_count = 0
                reconnect_attempts = 0
                while peer.address in self.peers:
                    try:
                        data = peer.dbus_client.read(CHAR_FRAME_OUT_UUID)
                        poll_count += 1
                        if data and len(data) > 0:
                            logger.info(f"[POLL] Polled {len(data)} bytes from {peer.address} (poll #{poll_count})")
                            if self._on_data_received:
                                self._on_data_received(peer, bytes(data))
                            else:
                                logger.warning(f"[POLL] No data callback registered!")
                        elif poll_count % 50 == 0:
                            logger.debug(f"[POLL] Poll #{poll_count} from {peer.address}: empty")
                    except Exception as e:
                        # If BlueZ reports the device is no longer connected, stop polling and
                        # drop the peer so higher layers can reconnect.
                        if NotConnectedError is not None and isinstance(e, NotConnectedError):
                            if reconnect_attempts < 1:
                                reconnect_attempts += 1
                                logger.warning(f"[POLL] DBus peer {peer.address} disconnected; trying reconnect")
                                try:
                                    if peer.dbus_client.connect():
                                        logger.info(f"[POLL] DBus reconnect succeeded for {peer.address}")
                                        continue
                                except Exception:
                                    logger.debug("DBus reconnect attempt failed", exc_info=True)
                            logger.warning(f"[POLL] DBus peer {peer.address} disconnected; dropping link")
                            break
                        logger.error(f"[POLL] DBus polling read failed for {peer.address}: {e}", exc_info=True)
                    time.sleep(0.2)  # Poll every 200ms
                # Ensure the peer is removed and callbacks fire.
                if peer.address in self.peers:
                    self.disconnect_from_device(peer.address)
                logger.info(f"[POLL] DBus polling stopped for {peer.address}")
            # Fall back to SimplePyBLE polling
            elif peer.peripheral:
                logger.info(f"[POLL] Starting SimplePyBLE polling thread for {peer.address}")
                while peer.peripheral.is_connected():
                    try:
                        data = peer.peripheral.read(SERVICE_UUID, CHAR_FRAME_OUT_UUID)
                        if data:
                            logger.info(f"[POLL] Polled {len(data)} bytes from {peer.address}")
                            if self._on_data_received:
                                self._on_data_received(peer, bytes(data))
                    except Exception:
                        logger.debug("Polling read failed for %s", peer.address, exc_info=True)
                    time.sleep(0.1)
            else:
                logger.error(f"[POLL] No polling method available for {peer.address}")

        thread = threading.Thread(target=_poll, daemon=True, name=f"ble-poll-{peer.address}")
        self._poll_threads[peer.address] = thread
        thread.start()
        logger.info(f"[BLE_MGR] Polling thread started for {peer.address}")

    def check_connection(self, address: str) -> bool:
        """Check if still connected to a device."""
        if address not in self.peers:
            return False
        peer = self.peers[address]
        if peer.dbus_client:
            try:
                if hasattr(peer.dbus_client, "is_connected"):
                    return bool(peer.dbus_client.is_connected())
            except Exception:
                return False
            # If we cannot query state, fall back to best-effort.
            return True
        if peer.peripheral:
            try:
                return peer.peripheral.is_connected()
            except:
                return False
        return False

    def send_data(self, address: str, data: bytes, 
                  service_uuid: str = SERVICE_UUID,
                  char_uuid: str = CHAR_DATA_UUID) -> bool:
        """Send data to a connected device."""
        if address not in self.peers:
            logger.warning(f"[BLE_MGR] send_data: address {address} not in peers")
            return False

        peer = self.peers[address]
        
        # Try DBus client first if available
        if peer.dbus_client:
            logger.info(f"[BLE_MGR] Sending {len(data)} bytes to {address} via DBus")
            try:
                result = peer.dbus_client.write(char_uuid, data)
                logger.info(f"[BLE_MGR] DBus write result: {result}")
                return result
            except Exception as e:
                if NotConnectedError is not None and isinstance(e, NotConnectedError):
                    logger.warning(f"[BLE_MGR] DBus peer {address} not connected; trying reconnect")
                    try:
                        if peer.dbus_client.connect():
                            return bool(peer.dbus_client.write(char_uuid, data))
                    except Exception:
                        logger.debug("DBus reconnect+write failed", exc_info=True)
                    return False
            except Exception as e:
                logger.error(f"DBus send failed: {e}", exc_info=True)
                return False
        
        # Fall back to SimplePyBLE
        logger.info(f"[BLE_MGR] Sending {len(data)} bytes to {address} via SimplePyBLE")
        if not peer.peripheral or not peer.peripheral.is_connected():
            logger.warning(f"[BLE_MGR] Peripheral not connected for {address}")
            return False

        try:
            peer.peripheral.write_request(service_uuid, char_uuid, data)
            peer.messages_routed += 1
            return True
        except Exception as e:
            logger.error(f"Send failed: {e}")
            return False

    def get_connected_peers(self) -> List[PeerDevice]:
        return [p for p in self.peers.values() if p.state in (ConnectionState.CONNECTED, ConnectionState.AUTHENTICATED)]

    def get_uplink(self) -> Optional[PeerDevice]:
        for peer in self.peers.values():
            if peer.is_uplink and peer.state in (ConnectionState.CONNECTED, ConnectionState.AUTHENTICATED):
                return peer
        return None

    def get_downlinks(self) -> List[PeerDevice]:
        return [p for p in self.peers.values() 
                if p.is_downlink and p.state in (ConnectionState.CONNECTED, ConnectionState.AUTHENTICATED)]

    @abstractmethod
    def start(self):
        pass

    @abstractmethod
    def stop(self):
        pass

    @abstractmethod
    def get_hop_count(self) -> int:
        pass
