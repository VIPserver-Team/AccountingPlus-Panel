"""Password-hashing exhaustion (audit finalisation, 2026-12-03). One Argon2id verification is ~50 ms and 64 MiB; the anonymous sign-in paths verify a password for anybody who asks.
They take a bounded slot first, so a flood can never hold dozens of hashes in memory at once; the RADIUS path (`verify_password` called directly) is not touched."""
import threading
import time

import pytest

from ng.security import passwords
from ng.clientapi import service as client_service
from ng.security.passwords import verify_password
from test_client_api import World


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path)
    w.customer("alice", "Pa55-word")
    return w


def test_a_busy_hasher_answers_429_to_every_anonymous_sign_in_and_counts_no_wrong_answer(world, monkeypatch):
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(passwords, "HASH_SLOTS", slots)
    monkeypatch.setattr(passwords, "HASH_WAIT_SECONDS", 0.2)
    slots.acquire()                                                                          # the only slot is taken (an attacker's flood)
    try:
        customer = world.login("alice", "Pa55-word")
        assert customer.status_code == 429 and customer.json() == {"error": {"code": "RATE_LIMITED"}}
        admin = world.http.post("/api/login", json={"username": "owner", "password": "owner-password"})
        assert admin.status_code == 429 and admin.json()["detail"] == "rate_limited" and admin.headers.get("retry-after")
        assert verify_password(client_service.DUMMY, "x") is False                            # the RADIUS path calls this directly: it never waits for a slot
    finally:
        slots.release()
    assert world.login("alice", "Pa55-word").status_code == 200                              # a busy answer is not a wrong answer: nothing was counted against the customer
    assert world.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).status_code == 200


def test_never_more_verifications_run_at_once_than_there_are_slots(tmp_path, monkeypatch):
    world = World(tmp_path, database_url=f"sqlite:///{tmp_path}/threads.db")                 # a file database: the in-memory one is not meant for parallel threads
    world.customer("alice", "Pa55-word")
    monkeypatch.setattr(passwords, "HASH_SLOTS", threading.BoundedSemaphore(3))
    monkeypatch.setattr(passwords, "HASH_WAIT_SECONDS", 5.0)
    running, peak, lock = [0], [0], threading.Lock()
    real = client_service.verify_password

    def watched(*args, **kwargs):
        with lock:
            running[0] += 1; peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        try:
            return real(*args, **kwargs)
        finally:
            with lock:
                running[0] -= 1

    monkeypatch.setattr(client_service, "verify_password", watched)
    codes = []
    threads = [threading.Thread(target=lambda i=i: codes.append(world.login("alice", "wrong-" + str(i)).status_code)) for i in range(24)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert peak[0] <= 3, peak
    print('\nstatuses:', sorted(set(codes)), len(codes))
    assert len(codes) == 24 and codes.count(401) >= 5                                         # every request was answered (the rest queued behind the slots), none ran beside the bound
