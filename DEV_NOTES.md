# DEV_NOTES

## Auditoria rápida (estado atual)

### 1) Transporte BLE (central + peripheral)
- **Abstração**: `common/transport.py` expõe central (SimpleBLE) + peripheral (BlueZ DBus).
- **Central (SimpleBLE)**:
  - Envio: `BLEManager.send_data()` faz `write_request` na `CHAR_DATA_UUID`.
  - Receção: tenta `notify` em `CHAR_FRAME_OUT_UUID`; fallback para polling.
- **Peripheral (BlueZ)**:
  - `common/bluez_peripheral.py` implementa advertising + GATT server via dbus-next/asyncio.
  - GATT: DeviceInfo (READ), FrameIn (WRITE), FrameOut (READ), legacy NID/HopCount (READ).
  - `update_advertisement()` re-regista o anúncio para refletir mudança de hopcount.
- **Descoberta**:
  - Preferência por `manufacturer_data()` em advertising: `NID(16B)+hopcount(1B)+role(1B)+adv_version(1B)`.
  - Fallback por leitura GATT: DeviceInfo → `CHAR_NID_UUID`/`CHAR_HOP_COUNT_UUID`.
- **Entrypoints / ficheiros**:
  - Node: `node/main.py` → `node/ble_node.py` → `common/transport.py`.
  - Sink: `sync/main.py` → `sync/ble_sink.py` → `common/transport.py`.
  - Router: `common/router.py` recebe frames via callbacks do transport.

### 2) DTLS real (RFC 6347)
- **Implementação**: `common/dtls.py` usa DTLS 1.2 via pyOpenSSL + MemoryBIO.
- **Integração**: `common/inbox.py` usa `DtlsManager` e `MessageType.DTLS_HANDSHAKE`/`DTLS_DATA`.
- **Verificacao**: o certificado do peer e validado contra o NID esperado e o role (sink/node).
- **Legado**: `common/dtls_legacy.py` mantém o DTLS-like anterior (não usado pelo Inbox atual).
- **Routing**: routers encaminham datagramas DTLS de forma opaca (apenas MAC por ligação).

### 3) Testes existentes
- Fragmentação/reassembly (`tests/test_fragment.py`)
- Anti-replay (`tests/test_replay.py`)
- DTLS loopback (`tests/test_dtls_loopback.py`)

## Pendências atuais
1. **Validação**: confirmar desconexão explícita de downlinks via DBus `Device1.Disconnect` em ambiente real.
