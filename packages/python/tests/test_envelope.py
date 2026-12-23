import asyncio
import dataclasses
import json
import threading
from datetime import timedelta

import pytest

import pteri_sdk as pteri

T0 = 1_765_000_000_000
SIGNER = pteri.PteriSigner.generate()
OTHER = pteri.PteriSigner.generate()


def make(payload="x", **options):
    return pteri.sign_envelope(SIGNER, payload, **{"now_ms": T0, **options})


def verify(signed, **options):
    return pteri.verify_envelope(signed, **{"now_ms": T0, **options})


def edited(signed, **fields):
    d = signed.to_dict()
    d["envelope"].update(fields)
    return d


def test_defaults():
    e = pteri.create_envelope("hi")
    assert e.v == 1 and e.expires_at - e.timestamp == 60_000
    assert len(e.nonce) == 22 and e.nonce != pteri.create_envelope("hi").nonce
    assert pteri.verify_envelope(pteri.sign_envelope(SIGNER, "hi")).valid  # real clock


def test_ttl_accepts_seconds_and_timedelta():
    for ttl, ms in ((300, 300_000), (0.5, 500), (timedelta(minutes=2), 120_000)):
        e = pteri.create_envelope("x", ttl=ttl)
        assert e.expires_at - e.timestamp == ms


@pytest.mark.parametrize("ttl", [0, -1, 300.001, 60_000, float("nan"), timedelta(minutes=6)])
def test_ttl_bounds(ttl):
    with pytest.raises(ValueError):
        pteri.create_envelope("x", ttl=ttl)


def test_payload_must_be_text():
    with pytest.raises(TypeError, match="json.dumps"):
        pteri.create_envelope({"a": 1})


def test_result_is_truthy_only_when_valid():
    s = make('{"a":1}')
    ok = verify(s)
    assert ok and ok.valid and ok.reason is None
    assert ok.envelope.payload == '{"a":1}' and ok.signer == SIGNER.address
    bad = verify(edited(s, payload="y"))
    assert not bad and bad.valid is False and bad.envelope is None


def test_time_window():
    s = make(ttl=10)
    assert verify(s, now_ms=T0 + 39_999).valid
    assert verify(s, now_ms=T0 + 40_000).reason == "EXPIRED"
    assert verify(s, now_ms=T0 + 10_000, clock_skew=0).reason == "EXPIRED"
    assert verify(make(now_ms=T0 + 30_001)).reason == "NOT_YET_VALID"
    assert verify(make(now_ms=T0 + 30_000)).valid


def test_ttl_too_long():
    s = make(ttl=120)
    assert verify(s, max_ttl=60).reason == "TTL_TOO_LONG"
    assert verify(edited(s, expiresAt=T0 + 3_600_000), max_ttl=9e9).reason == "TTL_TOO_LONG"


@pytest.mark.parametrize(
    "change",
    [{"payload": "y"}, {"nonce": "A" * 22}, {"timestamp": T0 - 1}, {"expiresAt": T0 + 59_999}, {"audience": "evil"}],
)
def test_any_edit_breaks_the_signature(change):
    assert verify(edited(make(audience="api"), **change)).reason == "BAD_SIGNATURE"


def test_removing_the_audience_or_swapping_the_address_breaks_the_signature():
    d = make(audience="api").to_dict()
    del d["envelope"]["audience"]
    assert verify(d).reason == "BAD_SIGNATURE"
    assert verify({**make().to_dict(), "address": OTHER.address}).reason == "BAD_SIGNATURE"


def test_audience_and_address():
    s = make(audience="a.example")
    assert verify(s, audience="b.example").reason == "AUDIENCE_MISMATCH"
    assert verify(make(), audience="a.example").reason == "AUDIENCE_MISMATCH"
    assert verify(s, address=OTHER.address).reason == "ADDRESS_MISMATCH"
    assert verify(s, audience="a.example", address=SIGNER.address.upper()).valid


def test_message_signature_is_not_an_envelope_signature():
    s = make()
    forged = {**s.to_dict(), "signature": SIGNER.sign_message(pteri.canonicalize_envelope(s.envelope))}
    assert verify(forged).reason == "BAD_SIGNATURE"


@pytest.mark.parametrize(
    "bad", [None, 1, "x", b"\xff", [], {}, "[" * 100_000, "1" * 5000, {"envelope": {}}, {"envelope": 1}]
)
def test_malformed_input_never_raises(bad):
    assert verify(bad).reason == "MALFORMED"


@pytest.mark.parametrize(
    "change",
    [
        {"nonce": "short"}, {"nonce": "A" * 22 + "\n"}, {"nonce": None}, {"timestamp": 1.5}, {"timestamp": True},
        {"timestamp": 2**53}, {"timestamp": float("inf")}, {"payload": 7}, {"payload": None}, {"extra": 1}, {1: 1},
        {"audience": ""}, {"audience": None}, {"audience": "a" * 257}, {"audience": "🔑" * 129},
    ],
)  # fmt: skip
def test_malformed_fields(change):
    assert verify(edited(make(), **{str(k): v for k, v in change.items()})).reason == "MALFORMED"


def test_malformed_outer_fields_and_nan():
    d = make().to_dict()
    assert verify({**d, "signature": "junk"}).reason == "MALFORMED"
    assert verify({**d, "address": 42}).reason == "MALFORMED"
    assert verify(json.dumps(edited(make(), timestamp=float("nan")))).reason == "MALFORMED"


@pytest.mark.parametrize("v", [2, "1", True, None])
def test_unsupported_version(v):
    assert verify(edited(make(), v=v)).reason == "UNSUPPORTED_VERSION"


def test_whole_number_floats_are_the_same_json_number():
    assert verify(edited(make(), v=1.0, timestamp=float(T0))).valid


def test_broken_signed_envelope_objects_never_raise():
    s = make()
    assert verify(dataclasses.replace(s, envelope=None)).reason == "MALFORMED"
    assert verify(dataclasses.replace(s, signature=None)).reason == "MALFORMED"
    assert verify(dataclasses.replace(s, envelope=dataclasses.replace(s.envelope, nonce=None))).reason == "MALFORMED"


def test_replay():
    store = pteri.MemoryNonceStore()
    nonce = "SAME_NONCE_1234567890"
    s = make(nonce=nonce)
    assert verify(s, nonce_store=store).valid
    assert verify(s, nonce_store=store, now_ms=T0 + 1).reason == "REPLAYED"
    # Same nonce from a different signer is a different envelope.
    assert verify(pteri.sign_envelope(OTHER, "x", nonce=nonce, now_ms=T0), nonce_store=store).valid


def test_forgeries_are_not_recorded():
    store = pteri.MemoryNonceStore()
    verify(edited(make(), payload="evil"), nonce_store=store)
    assert len(store) == 0


def test_store_forgets_expired_entries_and_rejects_when_full():
    store = pteri.MemoryNonceStore()
    assert store.check_and_set("a", T0 + 10, T0)
    assert not store.check_and_set("a", T0 + 10, T0 + 5)
    assert store.check_and_set("b", T0 + 5_000, T0 + 2_000)
    assert len(store) == 1
    tiny = pteri.MemoryNonceStore(1)
    assert verify(make(), nonce_store=tiny).valid
    assert verify(make(), nonce_store=tiny).reason == "NONCE_STORE_ERROR"


def test_store_is_thread_safe():
    store, accepted, s = pteri.MemoryNonceStore(), [], make()
    start = threading.Barrier(16)

    def attempt():
        start.wait()
        accepted.append(verify(s, nonce_store=store).valid)

    threads = [threading.Thread(target=attempt) for _ in range(16)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert accepted.count(True) == 1


class AsyncStore:
    def __init__(self):
        self.seen = set()

    async def check_and_set(self, key, expires_at, now):
        await asyncio.sleep(0)
        fresh = key not in self.seen
        self.seen.add(key)
        return fresh


class BrokenStore:
    def check_and_set(self, key, expires_at, now):
        raise ConnectionError("redis down")


def test_async_store():
    async def run():
        store, s = AsyncStore(), make()
        results = [await pteri.verify_envelope_async(s, now_ms=T0, nonce_store=store) for _ in range(2)]
        assert [r.reason for r in results] == [None, "REPLAYED"]
        assert (await pteri.verify_envelope_async(s, now_ms=T0, nonce_store=pteri.MemoryNonceStore())).valid
        assert (await pteri.verify_envelope_async(s, now_ms=T0, nonce_store=BrokenStore())).reason == "NONCE_STORE_ERROR"
        assert (await pteri.verify_envelope_async("junk", nonce_store=store)).reason == "MALFORMED"

    asyncio.run(run())


@pytest.mark.filterwarnings("ignore:coroutine")
def test_failing_or_async_store_fails_closed():
    assert verify(make(), nonce_store=BrokenStore()).reason == "NONCE_STORE_ERROR"
    # An un-awaited coroutine is truthy and must not count as "new".
    assert verify(make(), nonce_store=AsyncStore()).reason == "NONCE_STORE_ERROR"
