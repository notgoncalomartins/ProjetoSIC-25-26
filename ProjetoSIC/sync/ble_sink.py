"""BLE Sink - Gateway implementation using SimpleBLE."""

from __future__ import annotations

import logging
import threading
from typing import Optional, Dict

from common.ble_manager import PeerDevice
from common.transport import TransportManager
from common.config import HOP_COUNT_SINK, nid_to_hex
from common.network_controller import NetworkController
from common.router import Router
from common.certs import CertIdentity
from common.dtls import DtlsManager
from common.inbox import InboxService

logger = logging.getLogger(__name__)


class BLESink:
    """Sink (gateway) with routing, security, and network controls."""

    def __init__(
        self,
        nid: bytes,
        identity: CertIdentity,
        device_cert,
        device_key,
        ca_cert,
        link_manager: Optional[TransportManager] = None,
        adapter_id: Optional[str] = None,
    ):
        self.nid = nid
        self._link = link_manager or TransportManager(nid, role="sink", hopcount_provider=self.get_hop_count, adapter_id=adapter_id)
        self._monitor_thread: Optional[threading.Thread] = None
        self._running = False

        self._router = Router(
            local_identity=identity,
            device_cert=device_cert,
            device_key=device_key,
            ca_cert=ca_cert,
            link_manager=self._link,
            is_sink=True,
            sink_cert=device_cert,
        )

        self._network_controller = NetworkController(self._link)

        self._dtls = DtlsManager(
            device_cert=device_cert,
            device_key=device_key,
            ca_cert=ca_cert,
            is_sink=True,
        )
        self._inbox = InboxService(
            router=self._router,
            dtls=self._dtls,
            local_nid=self.nid,
            sink_nid=self.nid,
            is_sink=True,
        )

        self._link.on_connection_established(self._handle_connection_established)
        self._link.on_connection_lost(self._handle_disconnection)

        logger.info("Sink initialized (NID: %s)", nid_to_hex(self.nid))

    def get_hop_count(self) -> int:
        return HOP_COUNT_SINK

    def is_connected_to_network(self) -> bool:
        return True

    @property
    def discovered_devices(self):
        return self._link.discovered_devices

    def get_downlinks(self):
        return self._link.get_downlinks()

    def disconnect_from_device(self, address: str) -> bool:
        return self._link.disconnect_from_device(address)

    def get_forwarding_table(self) -> Dict[str, str]:
        return {nid_to_hex(nid): addr for nid, addr in self._router.forwarding_table.items()}

    def _handle_connection_established(self, peer: PeerDevice) -> None:
        peer.is_downlink = True
        peer.is_uplink = False
        self._router.register_link(peer, is_uplink=False, is_downlink=True)
        logger.info(
            "Sink downlink connected: addr=%s nid=%s hop=%s conn_id=%s",
            peer.address,
            peer.nid_hex,
            peer.hop_count,
            peer.connection_id,
        )

    def _handle_disconnection(self, peer: PeerDevice) -> None:
        self._router.unregister_link(peer)
        logger.warning(
            "Sink connection lost: addr=%s nid=%s hop=%s conn_id=%s",
            peer.address,
            peer.nid_hex,
            peer.hop_count,
            peer.connection_id,
        )

    def _start_connection_monitor(self) -> None:
        if self._monitor_thread and self._monitor_thread.is_alive():
            return
        self._monitor_thread = threading.Thread(target=self._monitor_connections, daemon=True)
        self._monitor_thread.start()

    def _monitor_connections(self) -> None:
        while self._running:
            for address, peer in list(self._link.peers.items()):
                if not self._link.check_connection(address):
                    self._link.disconnect_from_device(address)

    def start(self) -> None:
        logger.info("Starting Sink (NID: %s)", nid_to_hex(self.nid))
        self._running = True
        self._link.start()
        self._router.start()
        self._start_connection_monitor()
        logger.info("Sink ready.")

    def stop(self) -> None:
        logger.info("Stopping Sink...")
        self._running = False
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
        downlinks = self._link.get_downlinks()
        if downlinks:
            print("Bloqueio de heartbeat nos downlinks:")
            for peer in downlinks:
                blocked = "Sim" if self._router.is_heartbeat_blocked(peer.address) else "Não"
                print(f"  - {peer.address}: bloqueado={blocked}")
        else:
            print("Sem downlinks ligados.")
        print("=" * 60 + "\n")

    # =========================================================================
    # Status and Display
    # =========================================================================

    def get_status(self) -> dict:
        return {
            'nid': nid_to_hex(self.nid),
            'hop_count': HOP_COUNT_SINK,
            'role': 'SINK',
            'downlinks': [{'address': p.address, 'nid': p.nid_hex} for p in self._link.get_downlinks()],
            'forwarding_table': self.get_forwarding_table(),
            'missed_heartbeats': 0,
        }

    def get_inbox_messages(self):
        return self._inbox.received

    def print_status(self) -> None:
        status = self.get_status()
        print("\n" + "=" * 60)
        print("Estado do Sink")
        print("=" * 60)
        print(f"NID: {status['nid']}")
        print(f"Contagem de saltos: {status['hop_count']}")
        print(f"Downlinks: {len(status['downlinks'])}")
        for dl in status['downlinks']:
            print(f"  - {dl['address']} (NID: {dl['nid']})")
        print(f"Tabela de encaminhamento: {len(status['forwarding_table'])} entradas")
        for nid, addr in status['forwarding_table'].items():
            print(f"  {nid} -> {addr}")
        print("=" * 60)
