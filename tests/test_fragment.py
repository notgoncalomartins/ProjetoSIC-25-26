import os

from common.fragment import fragment, Reassembler
from common.config import GATT_MAX_CHUNK


def test_fragment_reassembly_roundtrip():
    payload = os.urandom(GATT_MAX_CHUNK * 3 + 25)
    parts = fragment(payload, GATT_MAX_CHUNK)
    assert len(parts) > 1

    r = Reassembler()
    assembled = None
    for part in parts:
        assembled = r.add_fragment(part)
    assert assembled == payload
