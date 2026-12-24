"""RETIRED: the one-phone-per-customer app login rule (Android 2.0, schema 46). The Owner cancelled it on 2026-11-18.

What stays, and why:
* The tables `client_devices` and `client_challenges` and the column `client_sessions.device_id` are kept as they are (no destructive migration). Nothing writes a device any more, and
  production never registered one. A session that carries a `device_id` from before the retirement is an ordinary session.
* `POST /api/client/v1/device/challenge` keeps answering, so a client built for the retired rule (Android 2.0, a first iOS build) that still asks for a challenge before it signs in does not
  break; the `device` proofs on login and refresh are accepted and ignored. Nothing is bound, compared or refused because of a phone.

The rule that replaced it is a VPN-session concurrency policy, not an app-login rule: see `ng.domain.concurrency` and docs/client/MULTI-LOGIN.md.
"""
import hashlib
import secrets as randomness
from datetime import timedelta

from sqlalchemy import delete

from ng.models import ClientChallenge

CHALLENGE_TTL = 120


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def issue_challenge(db, now) -> dict:
    nonce = randomness.token_urlsafe(24)
    db.add(ClientChallenge(nonce_hash=_digest(nonce), expires_at=now + timedelta(seconds=CHALLENGE_TTL)))
    return {"nonce": nonce, "expires_in": CHALLENGE_TTL}


def purge_challenges(db, now) -> None:
    db.execute(delete(ClientChallenge).where(ClientChallenge.expires_at <= now - timedelta(minutes=10)))
