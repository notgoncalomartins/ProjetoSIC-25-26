"""
Configuration constants for the IoT ad-hoc network.
"""

import uuid

# =============================================================================
# BLE Configuration
# =============================================================================

# Custom service UUID for our IoT network
SERVICE_UUID = "12345678-1234-5678-1234-56789abcdef0"

# Characteristic UUIDs
CHAR_NID_UUID = "12345678-1234-5678-1234-56789abcdef1"
CHAR_HOP_COUNT_UUID = "12345678-1234-5678-1234-56789abcdef2"
CHAR_DATA_UUID = "12345678-1234-5678-1234-56789abcdef3"
CHAR_CONTROL_UUID = "12345678-1234-5678-1234-56789abcdef4"
CHAR_DEVICE_INFO_UUID = "12345678-1234-5678-1234-56789abcdef5"
CHAR_FRAME_OUT_UUID = "12345678-1234-5678-1234-56789abcdef6"

# BLE scan settings
SCAN_TIMEOUT = 5.0  # seconds
SCAN_INTERVAL = 10.0  # seconds between scans

# =============================================================================
# Network Configuration
# =============================================================================

# NID size in bytes (128 bits = 16 bytes)
NID_SIZE = 16

# Hop count values
HOP_COUNT_SINK = 0
HOP_COUNT_DISCONNECTED = -1

# Heartbeat configuration
HEARTBEAT_INTERVAL = 5.0  # seconds between heartbeats
HEARTBEAT_TIMEOUT_COUNT = 3  # missed heartbeats before disconnect
HEARTBEAT_ENABLED_DEFAULT = True  # heartbeat enabled by default

# GATT transport
GATT_MAX_CHUNK = 180  # bytes, conservative payload per GATT op

# =============================================================================
# Security / Protocol Configuration
# =============================================================================

# Protocol framing
PROTOCOL_VERSION = 1
MAC_SIZE = 16  # bytes (truncated HMAC-SHA256)
SEQ_WINDOW_SIZE = 64

# Advertising payload
ADV_COMPANY_ID = 0xFFFF
ADV_PAYLOAD_VERSION = 1
ROLE_SINK = 1
ROLE_NODE = 2

# Authentication
AUTH_VERSION = 1
ECDH_CURVE = "P-521"

# Default credential paths (override via CLI if needed)
CA_CERT_PATH = "support/ca/ca_cert.pem"
SINK_CERT_PATH = "support/ca/sink_cert.pem"
SINK_KEY_PATH = "support/ca/sink_key.pem"

# Services
SERVICE_INBOX = "Inbox"

# =============================================================================
# Message Types
# =============================================================================

class MessageType:
    """Types of messages in the network."""
    HEARTBEAT = 0x01
    DATA = 0x02
    CONTROL = 0x03
    AUTH_HELLO = 0x10
    AUTH_PROVE = 0x11
    AUTH_ERROR = 0x12
    ROUTED = 0x20
    DTLS_HANDSHAKE = 0x30
    DTLS_DATA = 0x31
    DISCONNECT = 0xFF


class ControlCommand:
    """Network control commands."""
    # Search nearby IoT devices and show their hop count
    SEARCH = 0x01
    # Connect to a nearby IoT device (manual)
    CONNECT = 0x02
    # Stop sending heartbeat to a specific device (simulate broken link)
    STOP_HEARTBEAT = 0x03
    # Resume heartbeat to a specific device
    RESUME_HEARTBEAT = 0x04
    # Request status from a device
    STATUS_REQUEST = 0x05
    # Status response
    STATUS_RESPONSE = 0x06


class DeviceRole:
    SINK = "sink"
    NODE = "node"


class ConnectionState:
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    AUTHENTICATED = "authenticated"
    ERROR = "error"


# =============================================================================
# Helper Functions
# =============================================================================

def generate_nid() -> bytes:
    """Generate a random 128-bit NID."""
    return uuid.uuid4().bytes


def nid_to_hex(nid: bytes) -> str:
    """Convert NID bytes to hex string."""
    return nid.hex()


def hex_to_nid(hex_str: str) -> bytes:
    """Convert hex string to NID bytes."""
    return bytes.fromhex(hex_str)
