#!/usr/bin/env python3
"""
Sink - Main entry point for the network Sink (gateway).

This script starts the Sink device that:
- Acts as the root of the network tree
- Accepts connections from IoT nodes
- Manages the forwarding table
- Will later send heartbeat messages

Uses SimpleBLE for Bluetooth operations.
"""

import argparse
import logging
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.config import nid_to_hex, hex_to_nid, CA_CERT_PATH, SINK_CERT_PATH, SINK_KEY_PATH
from common.certs import extract_identity, load_certificate, load_private_key, verify_certificate_chain
from sync.ble_sink import BLESink

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(name)s %(levelname)s %(message)s'
)
logger = logging.getLogger(__name__)


class SinkUI:
    """Simple command-line user interface for Sink with Network Controls."""

    def __init__(self, sink: BLESink):
        self.sink = sink
        self._running = False

    def print_menu(self):
        """Print the control menu."""
        print("\n" + "-" * 50)
        print("Controlos do Sink")
        print("-" * 50)
        print("  --- Estado ---")
        print("  1. Mostrar estado")
        print("  2. Listar nós ligados")
        print("  3. Mostrar tabela de encaminhamento")
        print("")
        print("  --- Controlos de Rede ---")
        print("  4. [PESQUISA] Procurar dispositivos próximos + contagem de saltos")
        print("  5. [LIGAR] Ligação manual a dispositivo")
        print("  6. [HEARTBEAT] Parar heartbeat para dispositivo")
        print("  7. [HEARTBEAT] Retomar heartbeat para dispositivo")
        print("  8. Mostrar estado dos heartbeats")
        print("")
        print("  --- Gestão ---")
        print("  9. Desligar um nó")
        print("")
        print("  --- Inbox ---")
        print("  10. Mostrar mensagens Inbox recebidas")
        print("  0. Sair")
        print("-" * 50)

    def handle_command(self, cmd: str) -> bool:
        """
        Handle user command.
        
        Returns:
            False if should exit, True otherwise
        """
        cmd = cmd.strip()

        if cmd == "0":
            return False
        
        elif cmd == "1":
            self.sink.print_status()
        
        elif cmd == "2":
            downlinks = self.sink.get_downlinks()
            print(f"\nNós ligados ({len(downlinks)}):")
            if not downlinks:
                print("  Sem nós ligados.")
            for peer in downlinks:
                print(f"  - Endereço: {peer.address}")
                print(f"    NID: {peer.nid_hex}")
                print(f"    Mensagens encaminhadas: {peer.messages_routed}")
        
        elif cmd == "3":
            table = self.sink.get_forwarding_table()
            print(f"\nTabela de encaminhamento ({len(table)} entradas):")
            if not table:
                print("  Vazia.")
            for nid, addr in table.items():
                print(f"  {nid} -> {addr}")
        
        elif cmd == "4":
            # Network Control 1: Search nearby devices
            print("\n[CONTROLO DE REDE] A procurar dispositivos IoT próximos...")
            self.sink.search_nearby()
        
        elif cmd == "5":
            # Network Control 2: Manual connect
            if not self.sink.discovered_devices:
                print("Nenhum dispositivo descoberto. Execute a pesquisa primeiro (opção 4).")
            else:
                print("\nDispositivos descobertos:")
                for i, (addr, dev) in enumerate(self.sink.discovered_devices.items(), 1):
                    status = "✓" if dev.hop_count >= 0 else "✗"
                    print(f"  {i}. [{status}] {addr} | Saltos: {dev.hop_count} | RSSI: {dev.rssi}")
                
                choice = input("\nIntroduza o número do dispositivo ou endereço: ").strip()
                try:
                    idx = int(choice) - 1
                    addresses = list(self.sink.discovered_devices.keys())
                    if 0 <= idx < len(addresses):
                        address = addresses[idx]
                    else:
                        print("Seleção inválida.")
                        return True
                except ValueError:
                    address = choice
                
                print(f"\n[CONTROLO DE REDE] Ligação manual a {address}...")
                if self.sink.manual_connect_to(address):
                    print("✓ Ligado com sucesso!")
                else:
                    print("✗ Falha na ligação.")
        
        elif cmd == "6":
            # Network Control 3: Stop heartbeat
            downlinks = self.sink.get_downlinks()
            if not downlinks:
                print("Sem nós ligados.")
            else:
                print("\nNós ligados:")
                for i, peer in enumerate(downlinks, 1):
                    blocked = "🚫" if self.sink.is_heartbeat_blocked(peer.address) else "💓"
                    print(f"  {i}. {blocked} {peer.address}")
                
                choice = input("\nIntroduza o número do nó para PARAR o heartbeat: ").strip()
                try:
                    idx = int(choice) - 1
                    if 0 <= idx < len(downlinks):
                        peer = downlinks[idx]
                        print(f"\n[CONTROLO DE REDE] A parar heartbeat para {peer.address}...")
                        self.sink.stop_heartbeat_to(peer.address)
                    else:
                        print("Seleção inválida.")
                except ValueError:
                    print("Entrada inválida.")
        
        elif cmd == "7":
            # Resume heartbeat
            downlinks = self.sink.get_downlinks()
            if not downlinks:
                print("Sem nós ligados.")
            else:
                print("\nNós ligados:")
                for i, peer in enumerate(downlinks, 1):
                    blocked = "🚫" if self.sink.is_heartbeat_blocked(peer.address) else "💓"
                    print(f"  {i}. {blocked} {peer.address}")
                
                choice = input("\nIntroduza o número do nó para RETOMAR o heartbeat: ").strip()
                try:
                    idx = int(choice) - 1
                    if 0 <= idx < len(downlinks):
                        peer = downlinks[idx]
                        print(f"\n[CONTROLO DE REDE] A retomar heartbeat para {peer.address}...")
                        self.sink.resume_heartbeat_to(peer.address)
                    else:
                        print("Seleção inválida.")
                except ValueError:
                    print("Entrada inválida.")
        
        elif cmd == "8":
            # Show heartbeat status
            self.sink.show_heartbeat_status()
        
        elif cmd == "9":
            # Disconnect node
            downlinks = self.sink.get_downlinks()
            if not downlinks:
                print("Sem nós ligados.")
            else:
                print("\nNós ligados:")
                for i, peer in enumerate(downlinks, 1):
                    print(f"  {i}. {peer.address} (NID: {peer.nid_hex})")
                
                choice = input("Introduza o número do nó para desligar: ").strip()
                try:
                    idx = int(choice) - 1
                    if 0 <= idx < len(downlinks):
                        peer = downlinks[idx]
                        self.sink.disconnect_from_device(peer.address)
                        print(f"Desligado de {peer.address}")
                    else:
                        print("Seleção inválida.")
                except ValueError:
                    print("Entrada inválida.")

        elif cmd == "10":
            messages = self.sink.get_inbox_messages()
            print(f"\nMensagens Inbox ({len(messages)}):")
            if not messages:
                print("  Sem mensagens.")
            for msg in messages:
                print(f"  De {msg.src_nid.hex()}: {msg.text}")
        
        else:
            print("Comando desconhecido.")

        return True

    def run(self):
        """Run the interactive UI loop."""
        self._running = True
        
        print("\n" + "=" * 50)
        print("Sink iniciado")
        print("=" * 50)
        self.sink.print_status()
        
        while self._running:
            self.print_menu()
            
            try:
                cmd = input("Comando: ")
                self._running = self.handle_command(cmd)
            except EOFError:
                break
            except KeyboardInterrupt:
                print("\nInterrompido.")
                break
        
        print("A terminar...")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description='Sink (gateway) for BLE ad-hoc network')
    parser.add_argument('--nid', type=str, help='Sink NID (hex string). If not provided, generates a new one.')
    parser.add_argument('--nid-file', type=str, default='sink_nid.txt', help='File to save/load NID')
    parser.add_argument('--cert', type=str, default=SINK_CERT_PATH, help='Sink certificate path (PEM)')
    parser.add_argument('--key', type=str, default=SINK_KEY_PATH, help='Sink private key path (PEM)')
    parser.add_argument('--ca-cert', type=str, default=CA_CERT_PATH, help='CA certificate path (PEM)')
    parser.add_argument('--adapter', type=str, default=None, help='Bluetooth adapter to use (e.g., hci0, hci1)')
    parser.add_argument('--debug', action='store_true', help='Enable debug logging')
    
    args = parser.parse_args()
    
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    if not os.path.exists(args.cert):
        logger.error("Sink certificate not found: %s", args.cert)
        sys.exit(1)
    if not os.path.exists(args.key):
        logger.error("Sink private key not found: %s", args.key)
        sys.exit(1)
    if not os.path.exists(args.ca_cert):
        logger.error("CA certificate not found: %s", args.ca_cert)
        sys.exit(1)

    device_cert = load_certificate(args.cert)
    identity = extract_identity(device_cert)
    nid = identity.nid

    if args.nid:
        try:
            provided_nid = hex_to_nid(args.nid)
            if provided_nid != nid:
                logger.error("Provided NID does not match certificate NID.")
                sys.exit(1)
        except ValueError:
            logger.error("Invalid NID format. Must be 32 hex characters.")
            sys.exit(1)

    if args.nid_file:
        try:
            with open(args.nid_file, 'w') as f:
                f.write(nid_to_hex(nid))
        except Exception as e:
            logger.error("Error writing NID file: %s", e)

    ca_cert = load_certificate(args.ca_cert)
    verify_certificate_chain(device_cert, ca_cert)
    device_key = load_private_key(args.key)

    # Create and start sink
    sink = BLESink(
        nid=nid,
        identity=identity,
        device_cert=device_cert,
        device_key=device_key,
        ca_cert=ca_cert,
        adapter_id=args.adapter,
    )
    
    try:
        # Start the sink
        sink.start()
        
        # Run the UI
        ui = SinkUI(sink)
        ui.run()
        
    except Exception as e:
        logger.error(f"Error: {e}")
        import traceback
        traceback.print_exc()
    finally:
        sink.stop()


if __name__ == "__main__":
    main()
