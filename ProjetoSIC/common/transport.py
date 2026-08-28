"""Transport abstraction for BLE central + peripheral roles."""

from __future__ import annotations

import logging
from typing import Callable, Dict, Optional

from .ble_manager import BLEManager, PeerDevice, DiscoveredDevice
from .config import ConnectionState, HOP_COUNT_DISCONNECTED, ROLE_NODE, ROLE_SINK
from .fragment import fragment, Reassembler
from .config import GATT_MAX_CHUNK
from .bluez_peripheral import BluezPeripheralServer

logger = logging.getLogger(__name__)


class SimpleBleCentral(BLEManager):
    def start(self):
        self._running = True

    def stop(self):
        self._running = False

    def get_hop_count(self) -> int:
        return HOP_COUNT_DISCONNECTED


class TransportManager:
    def __init__(self, nid: bytes, role: str, hopcount_provider: Callable[[], int], adapter_id: Optional[str] = None):
        self._central = SimpleBleCentral(nid, adapter_id=adapter_id)
        self._central.on_connection_established(self._handle_central_connected)
        self._central.on_connection_lost(self._handle_central_disconnected)
        self._central.on_data_received(self._handle_central_data)

        self._role = ROLE_SINK if role == "sink" else ROLE_NODE
        self._hopcount_provider = hopcount_provider

        self._peripheral = BluezPeripheralServer(
            nid=nid,
            role=self._role,
            hopcount_provider=hopcount_provider,
            on_frame=self._handle_peripheral_data,
            on_connect=self._handle_peripheral_connected,
            on_disconnect=self._handle_peripheral_disconnected,
            adapter_id=adapter_id,
        )

        self.peers: Dict[str, PeerDevice] = self._central.peers
        self.discovered_devices: Dict[str, DiscoveredDevice] = self._central.discovered_devices
        self._on_connection_established: Optional[Callable[[PeerDevice], None]] = None
        self._on_connection_lost: Optional[Callable[[PeerDevice], None]] = None
        self._on_data_received: Optional[Callable[[PeerDevice, bytes], None]] = None

        self._conn_counter = 0
        self._reassemblers: Dict[str, Reassembler] = {}

    def on_connection_established(self, callback: Callable[[PeerDevice], None]):
        self._on_connection_established = callback

    def on_connection_lost(self, callback: Callable[[PeerDevice], None]):
        self._on_connection_lost = callback

    def on_data_received(self, callback: Callable[[PeerDevice, bytes], None]):
        self._on_data_received = callback

    def scan_for_devices(self, timeout_ms: int = None):
        return self._central.scan_for_devices(timeout_ms)

    def get_best_uplink_candidate(self):
        return self._central.get_best_uplink_candidate()

    def connect_to_device(self, address: str) -> Optional[PeerDevice]:
        return self._central.connect_to_device(address)

    def disconnect_from_device(self, address: str) -> bool:
        peer = self.peers.get(address)
        if not peer:
            return False
        self._reassemblers.pop(address, None)
        # Central-side peer (SimplePyBLE or DBus)
        if peer.peripheral or getattr(peer, "dbus_client", None):
            return self._central.disconnect_from_device(address)
        # Peripheral-side peer
        ok = self._peripheral.disconnect(address)
        if ok:
            return True
        self.peers.pop(address, None)
        self._reassemblers.pop(address, None)
        if self._on_connection_lost:
            self._on_connection_lost(peer)
        return True

    def disconnect_all(self):
        for address in list(self.peers.keys()):
            self.disconnect_from_device(address)

    def send_data(self, address: str, data: bytes) -> bool:
        peer = self.peers.get(address)
        if not peer:
            return False
        fragments = list(fragment(data, GATT_MAX_CHUNK))
        # We are Central
        if peer.peripheral or getattr(peer, "dbus_client", None):
            ok = True
            for frag in fragments:
                ok = self._central.send_data(address, frag) and ok
            return ok
        # We are peripheral
        else:
            for frag in fragments:
                self._peripheral.enqueue(address, frag)
        return True

    def check_connection(self, address: str) -> bool:
        peer = self.peers.get(address)
        if not peer:
            return False
        if peer.peripheral or getattr(peer, "dbus_client", None):
            return self._central.check_connection(address)
        return True

    def get_uplink(self) -> Optional[PeerDevice]:
        for peer in self.peers.values():
            if peer.is_uplink and peer.state in (ConnectionState.CONNECTED, ConnectionState.AUTHENTICATED):
                return peer
        return None

    def get_downlinks(self):
        return [p for p in self.peers.values() if p.is_downlink and p.state in (ConnectionState.CONNECTED, ConnectionState.AUTHENTICATED)]

    def start(self):
        self._central.start()
        self._peripheral.start()

    def stop(self):
        self._peripheral.stop()
        self._central.stop()

    def update_advertisement(self) -> None:
        self._peripheral.update_advertisement()

    # ------------------------------------------------------------------
    # Central callbacks
    # ------------------------------------------------------------------

    def _handle_central_connected(self, peer: PeerDevice) -> None:
        self._conn_counter += 1
        peer.connection_id = self._conn_counter
        if self._on_connection_established:
            self._on_connection_established(peer)

    def _handle_central_disconnected(self, peer: PeerDevice) -> None:
        if self._on_connection_lost:
            self._on_connection_lost(peer)

    def _handle_central_data(self, peer: PeerDevice, data: bytes) -> None:
        reassembler = self._reassemblers.setdefault(peer.address, Reassembler())
        try:
            assembled = reassembler.add_fragment(data)
        except Exception:
            logger.debug("Fragment parse failed from %s", peer.address, exc_info=True)
            return
        if assembled is None:
            return
        if self._on_data_received:
            self._on_data_received(peer, assembled)

    # ------------------------------------------------------------------
    # Peripheral callbacks
    # ------------------------------------------------------------------

    def _handle_peripheral_connected(self, address: str) -> None:
        if address in self.peers:
            logger.debug(f"[TRANSPORT] Peer {address} already exists")
            return
        self._conn_counter += 1
        peer = PeerDevice(
            address=address,
            nid=None,
            hop_count=HOP_COUNT_DISCONNECTED,
            state=ConnectionState.CONNECTED,
            peripheral=None,
            connection_id=self._conn_counter,
        )

        peer.is_downlink = True

        self.peers[address] = peer
        logger.info(f"[TRANSPORT] Peripheral connection registered: {address} as downlink")
        if self._on_connection_established:
            self._on_connection_established(peer)

    def _handle_peripheral_disconnected(self, address: str) -> None:
        peer = self.peers.pop(address, None)
        self._reassemblers.pop(address, None)
        if peer and self._on_connection_lost:
            self._on_connection_lost(peer)

    def _handle_peripheral_data(self, address: str, data: bytes) -> None:
        peer = self.peers.get(address)
        if not peer:
            logger.info(f"[TRANSPORT] Peripheral data from unknown peer {address}, creating peer")
            self._handle_peripheral_connected(address)
            peer = self.peers.get(address)
        if peer and self._on_data_received:
            self._on_data_received(peer, data)
