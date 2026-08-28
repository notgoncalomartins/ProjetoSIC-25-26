#!/usr/bin/env python3
"""
IoT Node - Main entry point.
"""

import argparse
import logging
import sys
import os
import random

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.config import generate_nid, nid_to_hex, hex_to_nid, CA_CERT_PATH, SINK_CERT_PATH
from common.certs import extract_identity, load_certificate, load_private_key, verify_certificate_chain
from node.ble_node import BLENode

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(levelname)s %(message)s')
logger = logging.getLogger(__name__)


class NodeUI:
    """Command-line UI for IoT Node with Network Controls."""
    
    def __init__(self, node: BLENode):
        self.node = node
        self._client_id = random.randint(1, 2**31 - 1)

    def print_menu(self):
        print("\n" + "-" * 50)
        print("Controlos do Nó IoT")
        print("-" * 50)
        print("  --- Estado ---")
        print("  1. Mostrar estado")
        print("  2. Listar dispositivos descobertos")
        print("")
        print("  --- Controlos de Rede ---")
        print("  3. [PESQUISA] Procurar dispositivos próximos + contagem de saltos")
        print("  4. [LIGAR] Ligação manual a dispositivo")
        print("  5. [HEARTBEAT] Parar heartbeat para downlink")
        print("  6. [HEARTBEAT] Retomar heartbeat para downlink")
        print("  7. Mostrar estado dos heartbeats")
        print("  8. Mostrar tabela de encaminhamento")
        print("")
        print("  --- Ligação ---")
        print("  9. Ligar ao uplink (auto)")
        print("  10. Desligar do uplink")
        print("")
        print("  --- Inbox ---")
        print("  11. Enviar mensagem Inbox para o Sink")
        print("  12. Mostrar mensagens Inbox recebidas")
        print("")
        print("  --- Depuração ---")
        print("  13. Enviar frame adulterado (MAC)")
        print("  14. Repetir último frame")
        print("  0. Sair")
        print("-" * 50)

    def run(self):
        print("\n" + "=" * 50)
        print("Nó IoT iniciado")
        print("=" * 50)
        self.node.print_status()
        
        while True:
            self.print_menu()
            try:
                cmd = input("Comando: ").strip()
                
                if cmd == "0":
                    break
                
                elif cmd == "1":
                    self.node.print_status()
                
                elif cmd == "2":
                    if not self.node.discovered_devices:
                        print("Nenhum dispositivo descoberto. Execute a pesquisa primeiro (opção 3).")
                    else:
                        print("\nDispositivos descobertos:")
                        for addr, d in self.node.discovered_devices.items():
                            status = "✓" if d.hop_count >= 0 else "✗"
                            print(f"  [{status}] {addr} | Saltos: {d.hop_count} | RSSI: {d.rssi}")
                
                elif cmd == "3":
                    # Network Control 1: Search nearby devices
                    print("\n[CONTROLO DE REDE] A procurar dispositivos IoT próximos...")
                    self.node.search_nearby()
                
                elif cmd == "4":
                    # Network Control 2: Manual connect
                    if not self.node.discovered_devices:
                        print("Nenhum dispositivo descoberto. Execute a pesquisa primeiro (opção 3).")
                    else:
                        print("\nDispositivos descobertos:")
                        for i, (addr, dev) in enumerate(self.node.discovered_devices.items(), 1):
                            status = "✓" if dev.hop_count >= 0 else "✗"
                            print(f"  {i}. [{status}] {addr} | Saltos: {dev.hop_count} | RSSI: {dev.rssi}")
                        
                        choice = input("\nIntroduza o número do dispositivo ou endereço: ").strip()
                        try:
                            idx = int(choice) - 1
                            addresses = list(self.node.discovered_devices.keys())
                            if 0 <= idx < len(addresses):
                                address = addresses[idx]
                            else:
                                print("Seleção inválida.")
                                continue
                        except ValueError:
                            address = choice
                        
                        print(f"\n[CONTROLO DE REDE] Ligação manual a {address}...")
                        if self.node.manual_connect_to(address):
                            print("✓ Ligado com sucesso!")
                        else:
                            print("✗ Falha na ligação.")
                
                elif cmd == "5":
                    # Network Control 3: Stop heartbeat
                    downlinks = self.node.get_downlinks()
                    if not downlinks:
                        print("Sem downlinks ligados.")
                    else:
                        print("\nDownlinks ligados:")
                        for i, peer in enumerate(downlinks, 1):
                            blocked = "🚫" if self.node.is_heartbeat_blocked(peer.address) else "💓"
                            print(f"  {i}. {blocked} {peer.address}")
                        
                        choice = input("\nIntroduza o numero do dispositivo para PARAR o heartbeat: ").strip()
                        try:
                            idx = int(choice) - 1
                            if 0 <= idx < len(downlinks):
                                peer = downlinks[idx]
                                print(f"\n[CONTROLO DE REDE] A parar heartbeat para {peer.address}...")
                                self.node.stop_heartbeat_to(peer.address)
                            else:
                                print("Seleção inválida.")
                        except ValueError:
                            print("Entrada inválida.")
                
                elif cmd == "6":
                    # Resume heartbeat
                    downlinks = self.node.get_downlinks()
                    if not downlinks:
                        print("Sem downlinks ligados.")
                    else:
                        print("\nDownlinks ligados:")
                        for i, peer in enumerate(downlinks, 1):
                            blocked = "🚫" if self.node.is_heartbeat_blocked(peer.address) else "💓"
                            print(f"  {i}. {blocked} {peer.address}")
                        
                        choice = input("\nIntroduza o numero do dispositivo para RETOMAR o heartbeat: ").strip()
                        try:
                            idx = int(choice) - 1
                            if 0 <= idx < len(downlinks):
                                peer = downlinks[idx]
                                print(f"\n[CONTROLO DE REDE] A retomar heartbeat para {peer.address}...")
                                self.node.resume_heartbeat_to(peer.address)
                            else:
                                print("Seleção inválida.")
                        except ValueError:
                            print("Entrada inválida.")
                
                elif cmd == "7":
                    # Show heartbeat status
                    self.node.show_heartbeat_status()

                elif cmd == "8":
                    table = self.node.get_status().get('forwarding_table', {})
                    print(f"\nTabela de encaminhamento ({len(table)} entradas):")
                    if not table:
                        print("  Vazia.")
                    for nid, addr in table.items():
                        print(f"  {nid} -> {addr}")

                elif cmd == "9":
                    # Auto connect to uplink
                    print("\nA procurar o melhor uplink...")
                    if self.node.find_and_connect_uplink():
                        print("✓ Ligado ao uplink!")
                        self.node.print_status()
                    else:
                        print("✗ Falha ao ligar a qualquer uplink.")

                elif cmd == "10":
                    self.node.disconnect_uplink()
                    print("Desligado do uplink.")

                elif cmd == "11":
                    message = input("Introduza a mensagem a enviar para o Sink: ").strip()
                    if not message:
                        print("Mensagem vazia; cancelado.")
                        continue
                    sent = self.node.send_inbox_message(message, self._client_id)
                    if sent:
                        print("✓ Mensagem enviada.")
                    else:
                        print("Handshake em curso. Tente enviar novamente daqui a momentos.")

                elif cmd == "12":
                    messages = self.node.get_inbox_messages()
                    print(f"\nMensagens Inbox ({len(messages)}):")
                    if not messages:
                        print("  Sem mensagens.")
                    for msg in messages:
                        print(f"  De {msg.src_nid.hex()}: {msg.text}")

                elif cmd == "13":
                    message = input("Introduza a mensagem a adulterar: ").strip()
                    if not message:
                        print("Mensagem vazia; cancelado.")
                        continue
                    sent = self.node.send_tampered_inbox(message, self._client_id)
                    if sent:
                        print("✓ Frame adulterado enviado (espera-se rejeição do MAC).")
                    else:
                        print("✗ Falha ao enviar frame adulterado.")

                elif cmd == "14":
                    sent = self.node.replay_last_uplink()
                    if sent:
                        print("✓ Replay enviado (espera-se rejeição por replay).")
                    else:
                        print("✗ Sem frame para replay ou uplink em falta.")

                else:
                    print("Comando desconhecido.")
                    
            except KeyboardInterrupt:
                break
        
        print("A terminar...")


def main():
    parser = argparse.ArgumentParser(description='IoT Node')
    parser.add_argument('--nid', type=str, help='NID (hex)')
    parser.add_argument('--nid-file', type=str, help='NID file')
    parser.add_argument('--cert', type=str, help='Device certificate path (PEM)')
    parser.add_argument('--key', type=str, help='Device private key path (PEM)')
    parser.add_argument('--ca-cert', type=str, default=CA_CERT_PATH, help='CA certificate path (PEM)')
    parser.add_argument('--sink-cert', type=str, default=SINK_CERT_PATH, help='Sink certificate path (PEM)')
    parser.add_argument('--adapter', type=str, default=None, help='Bluetooth adapter to use (e.g., hci0, hci1)')
    parser.add_argument('--debug', action='store_true')
    args = parser.parse_args()
    
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    nid = None
    device_cert = None
    identity = None

    if args.cert:
        device_cert = load_certificate(args.cert)
        identity = extract_identity(device_cert)
        nid = identity.nid
        if args.nid and hex_to_nid(args.nid) != nid:
            logger.error("Provided NID does not match certificate NID.")
            sys.exit(1)
    else:
        if args.nid:
            nid = hex_to_nid(args.nid)
        elif args.nid_file and os.path.exists(args.nid_file):
            with open(args.nid_file) as f:
                nid = hex_to_nid(f.read().strip())
        else:
            nid = generate_nid()
            logger.info("Generated NID: %s", nid_to_hex(nid))

    if nid is None:
        logger.error("Unable to determine NID")
        sys.exit(1)

    cert_path = args.cert or f"support/ca/{nid_to_hex(nid)}_cert.pem"
    key_path = args.key or f"support/ca/{nid_to_hex(nid)}_key.pem"

    if device_cert is None:
        if not os.path.exists(cert_path):
            logger.error("Certificate not found: %s", cert_path)
            sys.exit(1)
        device_cert = load_certificate(cert_path)
        identity = extract_identity(device_cert)

    if identity.nid != nid:
        logger.error("Certificate NID does not match selected NID")
        sys.exit(1)

    if not os.path.exists(key_path):
        logger.error("Private key not found: %s", key_path)
        sys.exit(1)
    device_key = load_private_key(key_path)

    if not os.path.exists(args.ca_cert):
        logger.error("CA certificate not found: %s", args.ca_cert)
        sys.exit(1)
    ca_cert = load_certificate(args.ca_cert)
    verify_certificate_chain(device_cert, ca_cert)

    if not os.path.exists(args.sink_cert):
        logger.error("Sink certificate not found: %s", args.sink_cert)
        sys.exit(1)
    sink_cert = load_certificate(args.sink_cert)

    node = BLENode(
        nid=nid,
        identity=identity,
        device_cert=device_cert,
        device_key=device_key,
        ca_cert=ca_cert,
        sink_cert=sink_cert,
        adapter_id=args.adapter,
    )
    try:
        node.start()
        NodeUI(node).run()
    finally:
        node.stop()


if __name__ == "__main__":
    main()
