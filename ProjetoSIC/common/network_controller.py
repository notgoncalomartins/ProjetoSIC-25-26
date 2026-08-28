"""
Network Controller - Implements network controls for debugging and testing.

Network Controls:
1. Search nearby IoT devices and show their hop count until the Sink
2. Connect to a nearby IoT device (manual control for debugging)
3. Stop sending heartbeat messages to a given IoT device (simulate broken link)
"""

import logging
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Callable, Set
from datetime import datetime

from .config import (
    ControlCommand,
    MessageType,
    HEARTBEAT_INTERVAL,
    HEARTBEAT_TIMEOUT_COUNT,
    HEARTBEAT_ENABLED_DEFAULT,
    HOP_COUNT_DISCONNECTED,
    nid_to_hex,
)

logger = logging.getLogger(__name__)


@dataclass
class SearchResult:
    """Result from searching nearby IoT devices."""
    address: str
    nid: Optional[bytes]
    hop_count: int
    rssi: int
    name: Optional[str] = None
    is_compatible: bool = False  # Has our service UUID
    timestamp: datetime = field(default_factory=datetime.now)

    @property
    def nid_hex(self) -> str:
        if self.nid:
            return nid_to_hex(self.nid)
        return "desconhecido"

    def __str__(self) -> str:
        status = "✓" if self.is_compatible else "✗"
        hop_str = str(self.hop_count) if self.hop_count >= 0 else "N/D"
        return f"[{status}] {self.address} | NID: {self.nid_hex[:16]}... | Saltos: {hop_str} | RSSI: {self.rssi}"


@dataclass
class HeartbeatState:
    """Tracks heartbeat state for a connected device."""
    address: str
    enabled: bool = True
    last_sent: Optional[datetime] = None
    last_received: Optional[datetime] = None
    counter: int = 0
    missed_count: int = 0

    def is_alive(self) -> bool:
        """Check if connection is alive based on heartbeat."""
        return self.missed_count < HEARTBEAT_TIMEOUT_COUNT


class NetworkController:
    """
    Implements network controls for debugging and monitoring.
    
    This class provides the three main control features:
    1. Search - Discover nearby devices and their hop counts
    2. Connect - Manual connection control for debugging
    3. Heartbeat Control - Stop/resume heartbeats to simulate link failures
    """

    def __init__(self, ble_manager):
        """
        Initialize NetworkController.
        
        Args:
            ble_manager: The BLEManager instance (BLENode or BLESink)
        """
        self._ble_manager = ble_manager
        self._heartbeat_states: Dict[str, HeartbeatState] = {}
        self._heartbeat_blocked: Set[str] = set()  # Addresses with blocked heartbeat
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._running = False
        self._heartbeat_counter = 0
        
        # Callbacks
        self._on_heartbeat_timeout: Optional[Callable] = None
        self._on_search_complete: Optional[Callable] = None

    # =========================================================================
    # Control 1: Search nearby IoT devices
    # =========================================================================

    def search_nearby_devices(self, timeout_ms: int = 5000) -> List[SearchResult]:
        """
        Search nearby IoT devices and show their hop count until the Sink.
        
        Args:
            timeout_ms: Scan timeout in milliseconds
            
        Returns:
            List of SearchResult with device info and hop counts
        """
        logger.info("Searching nearby IoT devices...")
        
        # Use BLE manager's scan functionality
        discovered = self._ble_manager.scan_for_devices(timeout_ms)
        
        results = []
        for device in discovered:
            result = SearchResult(
                address=device.address,
                nid=device.nid,
                hop_count=device.hop_count,
                rssi=device.rssi,
                name=device.name,
                is_compatible=(device.hop_count >= 0 or device.nid is not None),
            )
            results.append(result)
        
        # Sort by hop count (valid first), then by RSSI (stronger first)
        results.sort(key=lambda r: (
            0 if r.hop_count >= 0 else 1,  # Compatible devices first
            r.hop_count if r.hop_count >= 0 else 999,  # Lower hop count better
            -r.rssi  # Stronger signal better
        ))
        
        logger.info(f"Search complete. Found {len(results)} device(s), "
                   f"{sum(1 for r in results if r.is_compatible)} compatible.")
        
        if self._on_search_complete:
            self._on_search_complete(results)
        
        return results

    def print_search_results(self, results: List[SearchResult]) -> None:
        """Print search results in a formatted table."""
        print("\n" + "=" * 70)
        print("RESULTADOS DA PESQUISA - Dispositivos IoT Próximos")
        print("=" * 70)
        print(f"{'#':<3} {'Estado':<6} {'Endereço':<18} {'Saltos':<6} {'RSSI':<6} {'NID':<20}")
        print("-" * 70)
        
        if not results:
            print("  Nenhum dispositivo encontrado.")
        else:
            for i, r in enumerate(results, 1):
                status = "✓" if r.is_compatible else "✗"
                hop_str = str(r.hop_count) if r.hop_count >= 0 else "N/D"
                nid_short = r.nid_hex[:16] + "..." if r.nid else "desconhecido"
                print(f"{i:<3} [{status}]    {r.address:<18} {hop_str:<5} {r.rssi:<6} {nid_short:<20}")
        
        print("=" * 70)
        print(f"Total: {len(results)} dispositivos | Compatíveis: {sum(1 for r in results if r.is_compatible)}")
        print("✓ = Contagem de saltos válida (parte da rede) | ✗ = Dispositivo desconhecido")
        print("=" * 70 + "\n")

    # =========================================================================
    # Control 2: Connect to a nearby IoT device (manual)
    # =========================================================================

    def manual_connect(self, address: str) -> bool:
        """
        Manually connect to a nearby IoT device for debugging.
        
        Args:
            address: BLE address of the device to connect to
            
        Returns:
            True if connection successful, False otherwise
        """
        logger.info(f"Manual connect requested to: {address}")
        
        # Check if device was discovered
        if address not in self._ble_manager.discovered_devices:
            logger.error(f"Device {address} not found. Run search first.")
            print(f"Erro: Dispositivo {address} não encontrado. Execute a pesquisa primeiro.")
            return False
        
        device = self._ble_manager.discovered_devices[address]
        
        # Warn if connecting to incompatible device
        if device.hop_count < 0:
            logger.warning(f"Device {address} has no valid hop count. "
                          "It may not be part of the network.")
            print(f"Aviso: Dispositivo {address} parece estar desligado da rede.")
        
        # Use BLE manager's connect method
        peer = self._ble_manager.connect_to_device(address)
        
        if peer:
            # Initialize heartbeat state for this connection
            self._heartbeat_states[address] = HeartbeatState(
                address=address,
                enabled=HEARTBEAT_ENABLED_DEFAULT,
                last_sent=datetime.now(),
            )
            logger.info(f"Manual connection successful to {address}")
            return True
        else:
            logger.error(f"Manual connection failed to {address}")
            return False

    def manual_disconnect(self, address: str) -> bool:
        """
        Manually disconnect from a device.
        
        Args:
            address: BLE address of the device to disconnect
            
        Returns:
            True if disconnection successful
        """
        logger.info(f"Manual disconnect requested from: {address}")
        
        # Remove heartbeat state
        if address in self._heartbeat_states:
            del self._heartbeat_states[address]
        if address in self._heartbeat_blocked:
            self._heartbeat_blocked.discard(address)
        
        return self._ble_manager.disconnect_from_device(address)

    # =========================================================================
    # Control 3: Stop/Resume heartbeat (simulate broken link)
    # =========================================================================

    def stop_heartbeat_to_device(self, address: str) -> bool:
        """
        Stop sending heartbeat messages to a specific device.
        Used to simulate a broken link between two IoT devices.
        
        Args:
            address: BLE address of the device to stop heartbeats to
            
        Returns:
            True if heartbeat was stopped, False if device not found
        """
        if address not in self._ble_manager.peers:
            logger.error(f"Device {address} is not connected.")
            return False
        
        self._heartbeat_blocked.add(address)
        
        if address in self._heartbeat_states:
            self._heartbeat_states[address].enabled = False
        
        logger.info(f"Heartbeat STOPPED to device: {address}")
        print(f"✓ Heartbeat parado para {address}")
        print(f"  O dispositivo irá desligar após {HEARTBEAT_TIMEOUT_COUNT} heartbeats perdidos "
              f"({HEARTBEAT_TIMEOUT_COUNT * HEARTBEAT_INTERVAL} segundos)")
        
        return True

    def resume_heartbeat_to_device(self, address: str) -> bool:
        """
        Resume sending heartbeat messages to a specific device.
        
        Args:
            address: BLE address of the device to resume heartbeats to
            
        Returns:
            True if heartbeat was resumed, False if device not found
        """
        if address not in self._ble_manager.peers:
            logger.error(f"Device {address} is not connected.")
            return False
        
        self._heartbeat_blocked.discard(address)
        
        if address in self._heartbeat_states:
            self._heartbeat_states[address].enabled = True
            self._heartbeat_states[address].missed_count = 0
        
        logger.info(f"Heartbeat RESUMED to device: {address}")
        print(f"✓ Heartbeat retomado para {address}")
        
        return True

    def is_heartbeat_blocked(self, address: str) -> bool:
        """Check if heartbeat is blocked for a device."""
        return address in self._heartbeat_blocked

    def get_heartbeat_status(self) -> Dict[str, dict]:
        """Get heartbeat status for all connected devices."""
        status = {}
        for addr, state in self._heartbeat_states.items():
            status[addr] = {
                'enabled': state.enabled,
                'blocked': addr in self._heartbeat_blocked,
                'counter': state.counter,
                'missed': state.missed_count,
                'alive': state.is_alive(),
                'last_sent': state.last_sent.isoformat() if state.last_sent else None,
                'last_received': state.last_received.isoformat() if state.last_received else None,
            }
        return status

    def print_heartbeat_status(self) -> None:
        """Print heartbeat status for all devices."""
        print("\n" + "=" * 60)
        print("ESTADO DO HEARTBEAT")
        print("=" * 60)
        print(f"{'Endereço':<20} {'Ativo':<8} {'Bloqueado':<10} {'Perdidos':<8} {'Vivo':<6}")
        print("-" * 60)
        
        if not self._heartbeat_states:
            print("  Sem dispositivos ligados.")
        else:
            for addr, state in self._heartbeat_states.items():
                blocked = "Sim" if addr in self._heartbeat_blocked else "Não"
                enabled = "Sim" if state.enabled else "Não"
                alive = "Sim" if state.is_alive() else "Não"
                print(f"{addr:<20} {enabled:<8} {blocked:<10} {state.missed_count:<8} {alive:<6}")
        
        print("=" * 60 + "\n")

    # =========================================================================
    # Heartbeat Management
    # =========================================================================

    def start_heartbeat_service(self) -> None:
        """Start the heartbeat service thread."""
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            return
        
        self._running = True
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            daemon=True,
            name="HeartbeatService"
        )
        self._heartbeat_thread.start()
        logger.info("Heartbeat service started")

    def stop_heartbeat_service(self) -> None:
        """Stop the heartbeat service thread."""
        self._running = False
        if self._heartbeat_thread:
            self._heartbeat_thread.join(timeout=2)
        logger.info("Heartbeat service stopped")

    def _heartbeat_loop(self) -> None:
        """Main heartbeat loop - sends heartbeats to connected devices."""
        while self._running:
            time.sleep(HEARTBEAT_INTERVAL)
            
            if not self._running:
                break
            
            self._heartbeat_counter += 1
            self._send_heartbeats()
            self._check_heartbeat_timeouts()

    def _send_heartbeats(self) -> None:
        """Send heartbeat to all connected downlinks (not blocked)."""
        downlinks = self._ble_manager.get_downlinks()
        
        for peer in downlinks:
            if peer.address in self._heartbeat_blocked:
                logger.debug(f"Heartbeat blocked to {peer.address}")
                continue
            
            # Create heartbeat message
            heartbeat_data = self._create_heartbeat_message()
            
            # Send heartbeat
            success = self._ble_manager.send_data(
                peer.address,
                heartbeat_data,
            )
            
            if success:
                if peer.address in self._heartbeat_states:
                    self._heartbeat_states[peer.address].last_sent = datetime.now()
                    self._heartbeat_states[peer.address].counter = self._heartbeat_counter
                logger.debug(f"Heartbeat #{self._heartbeat_counter} sent to {peer.address}")

    def _create_heartbeat_message(self) -> bytes:
        """Create a heartbeat message with counter."""
        # Format: [MessageType(1)] [Counter(4)] [Timestamp(8)]
        timestamp = int(time.time())
        return struct.pack('>BIQ', MessageType.HEARTBEAT, self._heartbeat_counter, timestamp)

    def process_heartbeat(self, address: str, data: bytes) -> bool:
        """
        Process received heartbeat from uplink.
        
        Args:
            address: Address of sender
            data: Heartbeat message data
            
        Returns:
            True if heartbeat valid and processed
        """
        if len(data) < 5:
            return False
        
        msg_type, counter = struct.unpack('>BI', data[:5])
        
        if msg_type != MessageType.HEARTBEAT:
            return False
        
        # Update heartbeat state
        if address in self._heartbeat_states:
            self._heartbeat_states[address].last_received = datetime.now()
            self._heartbeat_states[address].missed_count = 0
            self._heartbeat_states[address].counter = counter
        else:
            self._heartbeat_states[address] = HeartbeatState(
                address=address,
                last_received=datetime.now(),
                counter=counter,
            )
        
        logger.debug(f"Heartbeat #{counter} received from {address}")
        
        # Forward to downlinks (flood the network)
        self._forward_heartbeat(data)
        
        return True

    def _forward_heartbeat(self, data: bytes) -> None:
        """Forward heartbeat to all downlinks."""
        downlinks = self._ble_manager.get_downlinks()
        
        for peer in downlinks:
            if peer.address not in self._heartbeat_blocked:
                self._ble_manager.send_data(peer.address, data)

    def _check_heartbeat_timeouts(self) -> None:
        """Check for heartbeat timeouts on uplink."""
        uplink = self._ble_manager.get_uplink()
        
        if uplink and uplink.address in self._heartbeat_states:
            state = self._heartbeat_states[uplink.address]
            
            if state.last_received:
                elapsed = (datetime.now() - state.last_received).total_seconds()
                expected_heartbeats = int(elapsed / HEARTBEAT_INTERVAL)
                state.missed_count = max(0, expected_heartbeats - 1)
                
                if state.missed_count >= HEARTBEAT_TIMEOUT_COUNT:
                    logger.warning(f"Heartbeat timeout! Missed {state.missed_count} heartbeats from {uplink.address}")
                    if self._on_heartbeat_timeout:
                        self._on_heartbeat_timeout(uplink)

    def register_device(self, address: str) -> None:
        """Register a new connected device for heartbeat tracking."""
        if address not in self._heartbeat_states:
            self._heartbeat_states[address] = HeartbeatState(
                address=address,
                enabled=HEARTBEAT_ENABLED_DEFAULT,
                last_sent=datetime.now(),
                last_received=datetime.now(),
            )

    def unregister_device(self, address: str) -> None:
        """Unregister a disconnected device."""
        if address in self._heartbeat_states:
            del self._heartbeat_states[address]
        self._heartbeat_blocked.discard(address)

    def on_heartbeat_timeout(self, callback: Callable) -> None:
        """Set callback for heartbeat timeout events."""
        self._on_heartbeat_timeout = callback

    def on_search_complete(self, callback: Callable) -> None:
        """Set callback for search complete events."""
        self._on_search_complete = callback
