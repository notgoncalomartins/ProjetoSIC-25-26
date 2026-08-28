"""BLE Node - IoT node implementation using SimpleBLE."""

from __future__ import annotations

import logging
import threading
import time
from typing import Optional

from common.ble_manager import PeerDevice
from common.transport import TransportManager
from common.config import HOP_COUNT_DISCONNECTED, ConnectionState, nid_to_hex, SERVICE_INBOX
from common.network_controller import NetworkController
from common.router import Router
from common.certs import CertIdentity, extract_identity
from common.dtls import DtlsManager
from common.inbox import InboxService

logger = logging.getLogger(__name__)


class BLENode:
    """IoT Node with routing, security, and network controls."""

    def __init__(
        self,
        nid: bytes,
        identity: CertIdentity,
        device_cert,
        device_key,
        ca_cert,
        sink_cert,
        link_manager: Optional[TransportManager] = None,
        adapter_id: Optional[str] = None,
    ):
        self.nid = nid
        self._link = link_manager or TransportManager(nid, role="node", hopcount_provider=lambda: self._hop_count, adapter_id=adapter_id)
        self._uplink: Optional[PeerDevice] = None
        self._hop_count: int = HOP_COUNT_DISCONNECTED
        self._auto_reconnect = True
        self._monitor_thread: Optional[threading.Thread] = None
        self._desired_uplink_address: Optional[str] = None
        self._running = False

        self._router = Router(
            local_identity=identity,
            device_cert=device_cert,
            device_key=device_key,
            ca_cert=ca_cert,
            link_manager=self._link,
            is_sink=False,
            sink_cert=sink_cert,
        )
        self._router.on_uplink_down(self._handle_heartbeat_timeout)

        self._network_controller = NetworkController(self._link)

        self._sink_identity = extract_identity(sink_cert)
        self._dtls = DtlsManager(
            device_cert=device_cert,
            device_key=device_key,
            ca_cert=ca_cert,
            is_sink=False,
        )
        self._inbox = InboxService(
            router=self._router,
            dtls=self._dtls,
            local_nid=self.nid,
            sink_nid=self._sink_identity.nid,
            is_sink=False,
        )

        self._link.on_connection_established(self._handle_connection_established)
        self._link.on_connection_lost(self._handle_connection_lost)

    @property
    def hop_count(self) -> int:
        return self._hop_count

    def get_hop_count(self) -> int:
        return self._hop_count

    def is_connected_to_network(self) -> bool:
        return self._uplink is not None and self._hop_count >= 0

    @property
    def discovered_devices(self):
        return self._link.discovered_devices

    def get_downlinks(self):
        return self._link.get_downlinks()

    def find_and_connect_uplink(self) -> bool:
        """Find and connect to best uplink."""
        if self._uplink and self._uplink.state == ConnectionState.CONNECTED:
            if self._link.check_connection(self._uplink.address):
                logger.info("Already connected to uplink")
                return True
            self._uplink = None
            self._hop_count = HOP_COUNT_DISCONNECTED

        logger.info("Searching for uplink...")
        self._link.scan_for_devices()

        candidate = self._link.get_best_uplink_candidate()
        if not candidate:
            self._hop_count = HOP_COUNT_DISCONNECTED
            self._link.update_advertisement()
            return False

        logger.info("Best candidate: %s (Hop: %s)", candidate.address, candidate.hop_count)
        self._desired_uplink_address = candidate.address
        peer = self._link.connect_to_device(candidate.address)
        if not peer:
            self._desired_uplink_address = None
            self._hop_count = HOP_COUNT_DISCONNECTED
            self._link.update_advertisement()
            return False
        return True

    def connect_as_downlink(self, address: str) -> bool:
        """Connect to a device as uplink (downlink from its perspective)."""
        if self._uplink:
            self.disconnect_uplink()

        self._desired_uplink_address = address
        peer = self._link.connect_to_device(address)
        if not peer:
            self._desired_uplink_address = None
            return False
        return True

    def disconnect_uplink(self) -> None:
        if self._uplink:
            self._link.disconnect_from_device(self._uplink.address)
            self._uplink = None
        self._hop_count = HOP_COUNT_DISCONNECTED
        self._link.update_advertisement()
        self._disconnect_all_downlinks()

    def _disconnect_all_downlinks(self) -> None:
        for peer in self._link.get_downlinks():
            self._link.disconnect_from_device(peer.address)

    def _handle_connection_established(self, peer: PeerDevice) -> None:
        if peer.address == self._desired_uplink_address:
            peer.is_uplink = True
            peer.is_downlink = False
            self._uplink = peer
            if peer.hop_count >= 0:
                self._hop_count = peer.hop_count + 1
            else:
                self._hop_count = HOP_COUNT_DISCONNECTED
            self._link.update_advertisement()
            self._router.register_link(peer, is_uplink=True, is_downlink=False)
            self._desired_uplink_address = None
            logger.info(
                "Node uplink established: addr=%s nid=%s hop=%s conn_id=%s",
                peer.address,
                peer.nid_hex,
                peer.hop_count,
                peer.connection_id,
            )
            return

        if self._hop_count < 0:
            logger.warning("Rejecting downlink; no uplink available")
            self._link.disconnect_from_device(peer.address)
            return

        peer.is_uplink = False
        peer.is_downlink = True
        self._router.register_link(peer, is_uplink=False, is_downlink=True)
        logger.info(
            "Node downlink connected: addr=%s nid=%s hop=%s conn_id=%s",
            peer.address,
            peer.nid_hex,
            peer.hop_count,
            peer.connection_id,
        )

    def _handle_connection_lost(self, peer: PeerDevice) -> None:
        logger.warning(
            "Node connection lost: addr=%s nid=%s hop=%s conn_id=%s",
            peer.address,
            peer.nid_hex,
            peer.hop_count,
            peer.connection_id,
        )
        self._router.unregister_link(peer)
        if peer.is_uplink:
            self._uplink = None
            self._hop_count = HOP_COUNT_DISCONNECTED
            self._link.update_advertisement()
            self._disconnect_all_downlinks()
            if self._auto_reconnect and self._router:
                self._reconnect_sequence()

    def _reconnect_sequence(self) -> None:
        time.sleep(2)
        self.find_and_connect_uplink()

    def _start_connection_monitor(self) -> None:
        if self._monitor_thread and self._monitor_thread.is_alive():
            return
        self._monitor_thread = threading.Thread(target=self._monitor_connections, daemon=True)
        self._monitor_thread.start()

    def _monitor_connections(self) -> None:
        while self._running:
            time.sleep(5)
            if self._uplink and not self._link.check_connection(self._uplink.address):
                self._link.disconnect_from_device(self._uplink.address)

    def start(self) -> None:
        logger.info("Starting Node (NID: %s)", nid_to_hex(self.nid))
        self._running = True
        self._link.start()
        self._router.start()
        self._start_connection_monitor()

    def stop(self) -> None:
        logger.info("Stopping Node...")
        self._running = False
        self._auto_reconnect = False
        self._router.stop()
        self._link.disconnect_all()
        self._link.stop()

    # =========================================================================
    # Network Controls
    # =========================================================================

    @property
    def network_controller(self) -> NetworkController:
        return self._network_controller

    def search_nearby(self, timeout_ms: int = 5000):
        results = self._network_controller.search_nearby_devices(timeout_ms)
        self._network_controller.print_search_results(results)
        return results

    def manual_connect_to(self, address: str) -> bool:
        self._desired_uplink_address = address
        return self._network_controller.manual_connect(address)

    def stop_heartbeat_to(self, address: str) -> bool:
        self._router.stop_heartbeat_to(address)
        return True

    def resume_heartbeat_to(self, address: str) -> bool:
        self._router.resume_heartbeat_to(address)
        return True

    def is_heartbeat_blocked(self, address: str) -> bool:
        return self._router.is_heartbeat_blocked(address)

    def show_heartbeat_status(self) -> None:
        print("\n" + "=" * 60)
        print("ESTADO DO HEARTBEAT")
        print("=" * 60)
        print(f"Perdidos do uplink: {self._router.missed_heartbeats}")
        downlinks = self._link.get_downlinks()
        if downlinks:
            print("Bloqueio de heartbeat nos downlinks:")
            for peer in downlinks:
                blocked = "Sim" if self._router.is_heartbeat_blocked(peer.address) else "Não"
                print(f"  - {peer.address}: bloqueado={blocked}")
        else:
            print("Sem downlinks ligados.")
        print("=" * 60 + "\n")

    def _handle_heartbeat_timeout(self, address: str) -> None:
        logger.warning("Heartbeat timeout from uplink %s", address)
        if self._uplink:
            self._link.disconnect_from_device(self._uplink.address)
        self._disconnect_all_downlinks()

    # =========================================================================
    # Status and Display
    # =========================================================================

    def get_status(self) -> dict:
        uplink_status = None
        if self._uplink:
            uplink_status = {
                'address': self._uplink.address,
                'nid': self._uplink.nid_hex,
            }
        return {
            'nid': nid_to_hex(self.nid),
            'hop_count': self._hop_count,
            'connected': self.is_connected_to_network(),
            'uplink': uplink_status,
            'downlinks': [{'address': p.address, 'nid': p.nid_hex} for p in self._link.get_downlinks()],
            'forwarding_table': {nid_to_hex(nid): addr for nid, addr in self._router.forwarding_table.items()},
            'missed_heartbeats': self._router.missed_heartbeats,
            'uplink_routed': self._router.messages_routed_uplink,
        }

    # =========================================================================
    # Inbox Service
    # =========================================================================

    def send_inbox_message(self, text: str, client_id: int) -> bool:
        return self._inbox.send_message(text, client_id)

    def get_inbox_messages(self):
        return self._inbox.received

    def send_tampered_inbox(self, text: str, client_id: int) -> bool:
        if not self._uplink:
            return False
        return self._router.send_tampered(
            self._uplink.address,
            SERVICE_INBOX,
            text.encode("utf-8"),
            client_id=client_id,
        )

    def replay_last_uplink(self) -> bool:
        if not self._uplink:
            return False
        return self._router.replay_last(self._uplink.address)

    def print_status(self) -> None:
        status = self.get_status()
        print("\n" + "=" * 60)
        print("Estado do Nó IoT")
        print("=" * 60)
        print(f"NID: {status['nid']}")
        print(f"Contagem de saltos: {status['hop_count']}")
        print(f"Ligado: {status['connected']}")
        if status['uplink']:
            print(f"Uplink: {status['uplink']['address']} (NID: {status['uplink']['nid']})")
        else:
            print("Uplink: Não ligado")
        print(f"Downlinks: {len(status['downlinks'])}")
        if status['downlinks']:
            for dl in status['downlinks']:
                print(f"  - {dl['address']} (NID: {dl['nid']})")
        print(f"Tabela de encaminhamento: {len(status['forwarding_table'])} entradas")
        if status['forwarding_table']:
            for nid, addr in status['forwarding_table'].items():
                print(f"  {nid} -> {addr}")
        print(f"Heartbeats perdidos: {status['missed_heartbeats']}")
        print(f"Encaminhadas via uplink: {status['uplink_routed']}")
        print("=" * 60)
