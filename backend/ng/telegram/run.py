"""One controlled polling process for all registered ISP bots, following legacy runner.py.

The API queues authenticated webhook deliveries for this same worker.
The worker never migrates a database; deploy/rehearse migrations separately.
"""
import os
import signal
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import select, text

from ng.db import make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import TelegramBot
from ng.ops.service import OpsService
from ng.security.secrets import FileSecretStore
from ng.telegram import panel, remote_commands, webhook
from ng.telegram.dispatcher import Dispatcher
from ng.telegram.service import TelegramService
from ng.telegram.transport import TelegramApiError


class Runner:
    def __init__(self, service, ops=None, sleep=time.sleep, wallet=None):
        self.service, self.ops, self.sleep, self.wallet = service, ops, sleep, wallet
        self.worker_id = uuid.uuid4().hex
        self.stop = None

    def _poll_bot(self, service, long_poll=0):
        if self.stop is not None and self.stop.is_set():
            return {"state": "stopping"}
        if not service.may_contact_telegram():
            return {"state": "blocked", "gates": service.gates()}
        if not service.acquire_lease(self.worker_id):
            return {"state": "busy"}
        generation = None
        try:
            bot = service.bot()
            generation = bot.generation
            service.reset_idle_cursor(generation)
            bot = service.bot()
            transport = service.transport(generation)
            queued = webhook.queued(service, generation)
            updates = queued if queued or bot.webhook_path_digest else transport.get_updates(
                offset=(bot.last_update_id or 0) + 1, timeout=long_poll)
            dispatcher = Dispatcher(service, transport, self.ops, self.wallet)
            dispatcher.generation = generation
            handled = failed = 0
            for update in updates[:100]:
                if (self.stop is not None and self.stop.is_set()) or not service.operational(generation) or not service.acquire_lease(self.worker_id):
                    break
                try:
                    dispatcher.handle_update(update)
                    handled += 1
                except TelegramApiError:
                    raise
                except Exception:
                    failed += 1  # update cursor was claimed first; never replay a completed mutation
                finally:
                    if queued:
                        webhook.forget(service, generation, update["update_id"])
            if service.operational(generation):
                service.record_status("degraded" if failed else "running", "telegram_updates_failed" if failed else "", generation=generation)
            return {"state": "ok", "updates": len(updates), "handled": handled, "failed": failed}
        except TelegramApiError as exc:
            service.record_status("error", exc.reason, generation=generation)
            return {"state": "error", "reason": "telegram"}
        except Exception:
            service.record_status("error", "telegram_worker_failed", generation=generation)
            return {"state": "error", "reason": "worker"}
        finally:
            service.release_lease(self.worker_id)

    def poll_once(self, long_poll=0, executor=None):
        with self.service.sessions() as db:
            ids = list(db.scalars(select(TelegramBot.id).order_by(TelegramBot.id)).all())
        if not ids:
            return {"state": "blocked", "gates": self.service.gates(), "idle": True}          # no bot is registered: nothing to poll
        if executor is None:
            results = {ident: self._poll_bot(self.service.for_bot(ident), long_poll) for ident in ids}
        else:
            futures = {ident: executor.submit(self._poll_bot, self.service.for_bot(ident), long_poll) for ident in ids}
            results = {}
            for ident, future in futures.items():
                try:
                    results[ident] = future.result()
                except Exception:
                    results[ident] = {"state": "error", "reason": "worker"}
        return next(iter(results.values())) if len(results) == 1 else {"state": "ok", "bots": results}

    def notify_once(self):
        with self.service.sessions() as db:
            ids = list(db.scalars(select(TelegramBot.id)).all())
        results = {}
        for ident in ids:
            if self.stop is not None and self.stop.is_set():
                break
            service = self.service.for_bot(ident)
            if not service.may_contact_telegram() or not service.acquire_lease(self.worker_id):
                results[ident] = {"state": "blocked"}
                continue
            try:
                results[ident] = {"state": "ok", **service.notify_once(service.transport(), stop=self.stop)}
            except Exception:
                service.record_status("error", "telegram_notification_failed")
                results[ident] = {"state": "error"}
            finally:
                service.release_lease(self.worker_id)
        return next(iter(results.values())) if len(results) == 1 else {"state": "ok", "bots": results}

    def _egress_tick(self):
        egress = getattr(self.service, "egress", None)
        if egress is None:
            return
        try:
            egress.tick()                                   # checks run only in automatic mode, at most every 30 seconds
        except Exception:
            pass                                            # a failed check never stops the polling loop

    def _commands(self, stop):
        last_heartbeat = float("-inf")
        while not stop.is_set():
            try:
                if time.monotonic() - last_heartbeat >= 10:
                    panel.write(self.service, "worker", {"online": True})
                    last_heartbeat = time.monotonic()
                if remote_commands.tick(self.service):
                    continue
            except Exception:
                pass  # command transport must not stop polling
            stop.wait(0.5)

    def run(self, stop, notify_every=60.0):
        self.stop = stop
        last_notify = 0.0
        commands = threading.Thread(target=self._commands, args=(stop,), name="telegram-commands", daemon=True)
        commands.start()
        try:
            # A bounded pool uses per-bot leases to isolate independent long polls.
            with ThreadPoolExecutor(max_workers=8, thread_name_prefix="telegram-poll") as pool:
                while not stop.is_set():
                    self._egress_tick()
                    result = self.poll_once(long_poll=5, executor=pool)
                    if not stop.is_set() and time.monotonic() - last_notify >= notify_every:
                        self.notify_once()
                        last_notify = time.monotonic()
                    stop.wait(15 if result.get("idle") else 1)
        finally:
            stop.set()
            commands.join(timeout=WAIT_FOR_COMMAND)


WAIT_FOR_COMMAND = remote_commands.WAIT + 2


def _customer_provisioner(sessions, secrets, directory):
    # A customer the bot created or changed is QUEUED in the database; the API's provisioning worker (one place, bounded, retried, never silent) does the panel and WireGuard work.
    from ng.domain.provisioning import queue_new
    return lambda customer_id: queue_new(sessions, [customer_id])


def main():
    if os.environ.get("NG_TELEGRAM_REMOTE") != "1":
        print("Telegram remote access is disabled.")
        return 0
    url = Path(os.environ.get("NG_DATABASE_FILE", "/etc/vpnplus-nextgen/database.url")).read_text().strip()
    engine = make_engine(url)
    with engine.connect() as connection:
        version = connection.execute(text("SELECT value FROM schema_meta WHERE key='schema_version'")).scalar()
        if not version or int(version) < 55:
            print("The Telegram migrations (schema 55) must be applied before starting the worker.")
            return 2
    sessions = make_sessions(engine)
    secrets = FileSecretStore(Path(os.environ.get("NG_SECRET_DIR", "/var/lib/vpnplus-nextgen/secrets")))
    directory = Directory(sessions, secrets)
    # The API and this independent worker share the actual financial and disconnect services.
    from ng.billing.wallet import WalletService
    from ng.billing.pricing import Billing, PricingService
    from ng.ras.management import ManagementService
    from ng.radius.service import RadiusPolicy
    from ng.sessions.sql import SqlStore
    wallet = WalletService(sessions, directory)
    directory.billing = Billing(sessions, wallet, PricingService(sessions, directory, wallet))
    management = ManagementService(sessions, directory, RadiusPolicy(SqlStore(sessions), secrets))
    from ng.security.vault import derive_key
    key_file = Path(os.environ.get("NG_BACKUP_KEY", "/etc/vpnplus-nextgen/backup.key"))
    if not key_file.is_file():
        print("The credential key (the backup key file) is missing; bot tokens cannot be opened.")
        return 2
    service = TelegramService(sessions, directory, secrets, credential_key=derive_key(key_file.read_bytes()))
    service.management = management
    service.provision_later = _customer_provisioner(sessions, secrets, directory)
    from ng.telegram.egress import Egress
    service.egress = Egress(sessions, secrets, credential_key=service.credential_key,
                            kill_switch=lambda: (service.config_dir / "telegram.disabled").exists(),
                            run_dir=os.environ.get("NG_TGVPN_RUN", "/run/vpnplus-nextgen-tgvpn"),
                            spool=os.environ.get("NG_TGVPN_SPOOL", "/var/lib/vpnplus-nextgen/tgvpn"))
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    Runner(service, OpsService(sessions, directory)).run(stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
