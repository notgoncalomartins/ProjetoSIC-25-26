# Relatório de Revisão

## Milestone 1–2 (baseline)
- Scaffolding BLE central (scan/connect/GATT write) em `common/ble_manager.py`.
- Controlos CLI para pesquisa/ligação/heartbeat em `node/main.py` e `sync/main.py`.
- Heartbeat e controlo de falhas em `common/router.py`.

## Gaps fechados
- **GAP A — Peripheral BLE (BlueZ)**: advertising + GATT server local implementados em `common/bluez_peripheral.py`, com integração via `common/transport.py`.
- **GAP B — DTLS real (RFC 6347)**: substituição do DTLS‑like por DTLS via OpenSSL/pyOpenSSL em `common/dtls.py`.

## Melhorias relevantes
- Abstração de transporte dual‑role (central + peripheral) em `common/transport.py`.
- Perfil GATT com DeviceInfo/FrameIn/FrameOut e fragmentação a nível de aplicação (`common/fragment.py`).
- Atualização de advertising via re-registo (`common/bluez_peripheral.py`) e desconexão explícita de downlinks (DBus `Device1.Disconnect`).
- Verificação de identidade DTLS (NID + role) com base no certificado do peer (`common/dtls.py`).
- Inbox fim‑a‑fim sobre DTLS real, com logs de cifra negociada (`common/inbox.py`).
- Testes para fragmentação, anti‑replay e loopback DTLS (`tests/`).
- Documentação base cobre dependências e passos de demo (`README.md`), mas falta secção de autores/contribuições (requisito do enunciado).

## Limitações residuais (não bloqueantes)
- A atualização dinâmica do advertising depende de re‑registo do anúncio no BlueZ; já existe `update_advertisement()`, mas pode exigir permissões de runtime do daemon.
- Desconexão de downlinks no modo peripheral é best-effort via DBus; se o Device1 não existir, fica dependente do timeout de inatividade.

## Breaking changes
- Nenhuma. As UIs mantêm o mesmo fluxo de comandos; foram feitas apenas traduções PT‑PT.
