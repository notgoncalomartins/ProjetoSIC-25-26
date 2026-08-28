# Projeto SIC 25/26 — Rede ad-hoc segura sobre BLE

Implementação de uma rede ad-hoc de dispositivos IoT sobre Bluetooth Low Energy (BLE), com topologia em árvore, encaminhamento por tabelas (NID→link), serviço de *heartbeat* assinado pelo Sink, autenticação mútua baseada em certificados X.509 (ECC P-521), chaves de sessão por ligação e proteção de integridade + anti-replay por MAC.

Este README é um relatório sucinto de design/implementação conforme o enunciado (project.pdf), incluindo: funcionalidades implementadas (com justificação), limitações, e itens não implementados/parciais.

## Estrutura do repositório
- `sync/`: código exclusivo do Sink (gateway/raiz)
- `node/`: código exclusivo dos nós IoT
- `common/`: lógica partilhada (transporte BLE, routing, auth, heartbeat, framing)
- `support/`: CA e ferramentas de provisioning (NID + certificados)

## Design e arquitetura

### Visão geral
- Cada dispositivo tem um NID (128-bit) provisionado e inscrito no certificado X.509.
- O Sink é a raiz da rede (hopcount 0) e envia heartbeats assinados.
- Um nó escolhe um uplink com menor hopcount de forma **lazy**: escolhe quando entra na rede; só troca quando perde o uplink.
- Encaminhamento é feito por tabela de forwarding (estilo switch): ao receber tráfego de um `src_nid` por um link, aprende `src_nid -> address`.

### Transporte BLE (central + peripheral)
- `common/transport.py`: abstração com dois papéis em simultâneo:
  - Central (cliente GATT) para ligar a um uplink.
  - Peripheral (servidor GATT + advertising) para aceitar downlinks.
- `common/bluez_peripheral.py`: servidor GATT + advertising via BlueZ/DBus.
- `common/ble_manager.py`: central BLE via SimplePyBLE; quando o peer é um peripheral BlueZ, é usado *fallback* DBus (`common/dbus_gatt_client.py`) para estabilidade.

### Perfil GATT
Service UUID: `12345678-1234-5678-1234-56789abcdef0`

- **DeviceInfo (READ)** `CHAR_DEVICE_INFO_UUID`:
  - `NID(16) | role(1) | hopcount(1) | protocol_version(1) | flags(1)`
- **FrameIn (WRITE/WRITE_NO_RESP)** `CHAR_DATA_UUID`: entrada de frames
- **FrameOut (READ)** `CHAR_FRAME_OUT_UUID`: saída de frames (modelo pull pelo central)

### Fragmentação e reassemblagem
- Fragmentação a nível de aplicação para respeitar `GATT_MAX_CHUNK`.
- Reassemblagem antes de validar MAC/anti-replay.

### Autenticação mútua + chaves de sessão (por ligação)
- `common/auth.py` + `common/router.py`
- Handshake por link:
  1) `AUTH_HELLO`: inclui certificado + nonce + chave efémera ECDH
  2) `AUTH_PROVE`: assinatura do transcript
- Derivação de chave de sessão por ECDH + HKDF, garantindo chave nova em cada sessão.
- Verificação de CA e binding NID↔certificado (access control ao nível do sistema).

### Integridade e anti-replay por ligação
- Frames com MAC por ligação (`common/secure_frame.py`, `common/link_security.py`, `common/replay.py`).
- Rejeição de replay por janela/estado de sequência.

### Heartbeat (liveness) conforme o enunciado
- Apenas o Sink gera heartbeat (a cada `HEARTBEAT_INTERVAL`).
- Payload contém contador + timestamp e é **assinado** com a chave privada do Sink.
- Todos os nós verificam assinatura com o certificado do Sink e fazem flood para downlinks.
- Ao perder `HEARTBEAT_TIMEOUT_COUNT` heartbeats consecutivos, o nó considera uplink em baixo e derruba a sua sub-árvore.

## Funcionalidades implementadas (com justificação)

### Topologia e controlo de rede (Sec. 3 e 4)
- **Hopcount e abordagem lazy**: escolha de uplink pelo menor hopcount observado no advertising; só troca quando perde o uplink.
- **Teardown de sub-árvore**: ao perder uplink, o nó desconecta downlinks e volta a procurar uplink.
- **Network controls (menus)**:
  - Pesquisa de dispositivos próximos + hopcount
  - Ligação manual/automática ao uplink
  - Parar/retomar heartbeat para um downlink direto (simula link quebrado)

### Endereçamento e routing por NID (Sec. 3.1)
- NID (128-bit) como identificador e addressing.
- Aprendizagem de forwarding table por observação de tráfego (estilo switch).

### Segurança (Sec. 5)
- **Certificados X.509 emitidos por CA** (`support/ca_tool.py`), curva ECC P-521.
  - A utilização de ECC P-521 oferece um elevado nível de segurança com tamanhos de chave reduzidos e menor custo computacional, sendo adequada a dispositivos com recursos limitados e resistente a ataques de *brute force*.
- **Autenticação mútua após ligação BLE** e **sessão com chave única** por reconexão.
  - A autenticação mútua previne ataques de *impersonation* e *man-in-the-middle* (MITM), garantindo que ambas as entidades são legítimas. A geração de novas chaves de sessão em cada reconexão assegura *forward secrecy*, limitando o impacto de uma eventual chave comprometida.
- **MAC + anti-replay** por ligação para integridade e freshness.
  - O MAC protege contra alterações maliciosas das mensagens, enquanto a proteção anti-replay garante *freshness*, prevenindo ataques baseados na repetição de mensagens válidas, particularmente relevantes em redes sem fios como o bluetooth que estamos a usar.

### Serviço Inbox (Sec. 5.7 + UI)
- Serviço `Inbox` identificado por nome (`SERVICE_INBOX`).
- Envio de mensagens (Node→Sink) e listagem de mensagens recebidas no Sink e nos nós.
- ACK automático no Sink (para demo).

## Funcionalidades parciais / não implementadas

### DTLS end-to-end (Sec. 5.7) — **parcial**
- Existe uma implementação tentativa em `common/dtls.py` (pyOpenSSL), mas está bloqueada por limitações do ambiente (`DTLS MemoryBIO not supported by pyOpenSSL`).
- **Estado atual**: o Inbox usa o canal autenticado e protegido por MAC por ligação (não DTLS fim-a-fim).

### Estabilidade BLE / interferência de gestores Bluetooth — limitação prática
- Em alguns ambientes, SimplePyBLE pode “conectar” mas não conseguir operar GATT com peripherals BlueZ; por isso existe fallback DBus.

## Como executar

### Requisitos
- Linux com BlueZ ativo
- Python 3.10+

### Dependências
As bibliotecas são:
- `simplepyble` (scan e central)
- `cryptography` (ECC, X.509, HKDF)
- `pyOpenSSL` (caminho DTLS experimental)
- `dbus-python` + `PyGObject` (peripheral BlueZ e fallback DBus)
- `pytest` (testes)

### Instalação
```bash
python3 -m pip install -r requirements.txt
```

### Provisioning (CA + certificados)
Substituir os placeholders abaixo (NIDs) pelos valores do ambiente de demonstração.

```bash
python3 support/ca_tool.py init-ca --out-dir support/ca
python3 support/gen_nid.py
python3 support/ca_tool.py issue --nid <SINK_NID_HEX> --sink --prefix sink --out-dir support/ca
python3 support/ca_tool.py issue --nid <NODE1_NID_HEX> --prefix <NODE1_NID_HEX> --out-dir support/ca
```

### Execução (Sink + Node)
Substituir os placeholders abaixo (adapter/certificados) pelos valores do ambiente de demonstração.

Sink:
```bash
python3 sync/main.py --adapter <HCI_ADAPTER> \
  --cert <SINK_CERT_PEM> --key <SINK_KEY_PEM> --ca-cert <CA_CERT_PEM>
```

Node:
```bash
python3 node/main.py --adapter <HCI_ADAPTER> \
  --cert <NODE_CERT_PEM> --key <NODE_KEY_PEM> \
  --ca-cert <CA_CERT_PEM> --sink-cert <SINK_CERT_PEM>
```

## Autores e contribuições 

- Bruno Pereira (112726) - 25%
- Gonçalo Martins (112678) - 25%
- Miguel Mota (119934) - 25%
- Tiago Brito (112911) - 25%
