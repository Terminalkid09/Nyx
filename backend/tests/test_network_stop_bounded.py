"""Issue #6: capture stop must be bounded and the sniffer callback non-blocking.

The sniffer callback used to block up to 0.5s on a full packet queue, and
``stop()`` waited up to 5s for the scapy thread. These tests use a real
``PacketCapture``, a real bounded queue and a real thread that stays blocked
on an event, so the timing behaviour is measured end to end.
"""
import queue
import threading
import time

from core.network.capture import PacketCapture


class _FakeScapyPacket:
    """Minimal stand-in for a scapy packet read by the real callback."""

    time = time.time()

    def __bytes__(self):
        return b"\x00" * 60


class _StubSniffer:
    """AsyncSniffer face over a real thread, recording how it is stopped."""

    def __init__(self, thread: threading.Thread):
        self.thread = thread
        self.stop_calls: list[bool] = []

    def stop(self, join: bool = True):
        self.stop_calls.append(join)

    def join(self, timeout: float | None = None):
        # Same contract as asyncore/AsyncSniffer: join the real thread.
        self.thread.join(timeout)


def test_full_queue_does_not_block_the_sniffer_callback():
    capture = PacketCapture(interface="lo", bpf_filter="tcp")
    capture._packet_queue = queue.Queue(maxsize=1)
    capture._running = True

    packet = _FakeScapyPacket()
    capture._on_scapy_packet(packet)  # fills the single queue slot
    assert capture._packet_queue.qsize() == 1

    started = time.perf_counter()
    capture._on_scapy_packet(packet)  # queue is full: must drop, not block
    elapsed = time.perf_counter() - started

    assert elapsed < 0.2, f"callback blocked for {elapsed:.2f}s on a full queue"
    assert capture._stats["packets_received"] == 2
    assert capture._stats["packets_dropped"] == 1
    assert capture._stats["errors"] == 0
    assert capture._packet_queue.qsize() == 1


def test_stop_is_bounded_even_when_the_sniffer_thread_is_stuck():
    capture = PacketCapture(interface="lo", bpf_filter="tcp")
    release = threading.Event()
    thread = threading.Thread(target=release.wait, args=(30,), daemon=True)
    thread.start()
    sniffer = _StubSniffer(thread)
    capture._sniffer = sniffer
    capture._running = True

    try:
        started = time.perf_counter()
        capture.stop()
        elapsed = time.perf_counter() - started
    finally:
        release.set()
        thread.join(timeout=2)

    # Old code joined for 5s; the fix detaches after a 2s bound.
    assert elapsed < 3.0, f"stop waited {elapsed:.2f}s on a stuck sniffer"
    assert elapsed >= 1.8, "the bounded join should actually wait up to 2s"
    assert sniffer.stop_calls == [False]  # join=False: do not block in stop()
    assert capture._running is False
    assert capture._sniffer is None


def test_stop_returns_immediately_when_not_running():
    capture = PacketCapture(interface="lo", bpf_filter="tcp")
    started = time.perf_counter()
    capture.stop()
    assert time.perf_counter() - started < 0.1
