#!/usr/bin/env python3
"""Disposable local PostgreSQL rehearsal. Does NOT qualify Ubuntu/systemd/ACME.

Requires local PostgreSQL binaries. Creates only a new temporary cluster, binds
loopback on a free port, and stops it in finally. Never uses a configured database.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pg-bin', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location('installer_application', root / 'deploy/installer/application.py')
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    from ng.api.app import create_app
    from ng.security.secrets import FileSecretStore
    from ng.db import make_engine
    import uvicorn
    def port():
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            return sock.getsockname()[1]
    def cmd(name, *values, data=None):
        result = subprocess.run([str(args.pg_bin / name), *map(str, values)], input=data, capture_output=True)
        if result.returncode:
            raise RuntimeError(name + ' failed (private lab logs withheld)')
        return result.stdout
    def post(address, body):
        request = urllib.request.Request(address, data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(request, timeout=10) as result:
            return json.load(result)
    with tempfile.TemporaryDirectory(prefix='accountingplus-pg-lab-') as temp:
        lab = Path(temp)
        cluster, sockdir = lab / 'pg', lab / 'socket'
        sockdir.mkdir(mode=0o700)
        config, state = lab / 'config', lab / 'state'
        config.mkdir(mode=0o700)
        dbport, webport = port(), port()
        cmd('initdb', '-D', cluster, '-A', 'trust', '--no-locale', '--encoding=UTF8')
        cmd('pg_ctl', '-D', cluster, '-l', lab / 'postgres.log', '-o', f'-h 127.0.0.1 -p {dbport} -k {sockdir}', '-w', 'start')
        server = None
        thread = None
        try:
            database_password = secrets.token_hex(32)
            cmd('psql', '-X', '-v', 'ON_ERROR_STOP=1', '-h', sockdir, '-p', dbport, '-d', 'postgres',
                data=f"CREATE ROLE accountingplus_lab_app LOGIN NOSUPERUSER CREATEDB NOCREATEROLE PASSWORD '{database_password}';".encode())
            cmd('createdb', '-h', sockdir, '-p', dbport, '--owner=accountingplus_lab_app', 'accountingplus_lab')
            database = f'postgresql+psycopg://accountingplus_lab_app:{database_password}@127.0.0.1:{dbport}/accountingplus_lab'
            (config / 'database.url').write_text(database)
            (config / 'database.url').chmod(0o600)
            chosen_password = secrets.token_urlsafe(20)
            adapter.execute('initialize', {'username': 'lab-owner', 'password': chosen_password}, config, state)
            baseline = adapter.execute('check', {}, config, state)
            assert baseline['counts'] == dict(admins=1, customers=0, groups=0, nas=0, sessions=0, resellers=0)
            token = secrets.token_urlsafe(32)
            app = create_app(database, token, FileSecretStore(state / 'secrets'), state / 'backups',
                             config / 'backup.key', config, ops_background=False)
            server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=webport, log_level='error'))
            thread = threading.Thread(target=server.run)
            thread.start()
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            address = f'http://127.0.0.1:{webport}'
            with urllib.request.urlopen(address + '/healthz') as response:
                assert json.load(response)['status'] == 'ok'
            assert post(address + '/api/login', {'username': 'lab-owner', 'password': chosen_password})['token']
            try:
                adapter.execute('initialize', {'username': 'second-owner', 'password': 'x'}, config, state)
                raise AssertionError('fresh initializer accepted a populated database')
            except ValueError as exc:
                assert str(exc) == 'fresh_database_not_empty'
            adapter.execute('migrate', {}, config, state)
            assert adapter.execute('check', {}, config, state)['counts'] == baseline['counts']
            dump = cmd('pg_dump', '-h', sockdir, '-p', dbport, '-Fc', '--no-owner', '--no-acl', 'accountingplus_lab')
            dumpfile = lab / 'verified.dump'
            dumpfile.write_bytes(dump)
            cmd('pg_restore', '--list', dumpfile)
            cmd('createdb', '-h', sockdir, '-p', dbport, '-U', 'accountingplus_lab_app', 'accountingplus_restore_lab')
            cmd('pg_restore', '-h', sockdir, '-p', dbport, '--exit-on-error', '--no-owner', '--no-acl',
                '-U', 'accountingplus_lab_app', '-d', 'accountingplus_restore_lab', dumpfile)
            from sqlalchemy.engine import make_url
            restored = make_engine(make_url(database).set(database='accountingplus_restore_lab').render_as_string(hide_password=False))
            from sqlalchemy import text
            with restored.connect() as connection:
                assert connection.execute(text('SELECT count(*) FROM customers')).scalar() == 0
                assert connection.execute(text('SELECT count(*) FROM admins')).scalar() == 1
                role = connection.execute(text("SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user")).one()
                assert tuple(role) == (False, True, False)
            restored.dispose()
            adapter.execute('reset-password', {'username': 'lab-owner', 'password': chosen_password + '2'}, config, state)
            assert post(address + '/api/login', {'username': 'lab-owner', 'password': chosen_password + '2'})['token']
            app.state.engine.dispose()
            print(json.dumps({'environment': 'macOS disposable PostgreSQL 16 cluster', 'schema': baseline['schema'],
                              'fresh_migrations': 'PASS', 'empty_customer_database': 'PASS', 'real_http_owner_login': 'PASS',
                              'custom_backend_port': webport, 'duplicate_initialization_refused': 'PASS',
                              'idempotent_migrations': 'PASS', 'pg_dump_restore': 'PASS', 'password_reset': 'PASS',
                              'non_superuser_staging_database_permissions': 'PASS',
                              'ubuntu_installation_systemd_nginx_acme': 'NOT TESTED'}, indent=2))
        finally:
            if server:
                server.should_exit = True
            if thread:
                thread.join(timeout=10)
            cmd('pg_ctl', '-D', cluster, '-m', 'immediate', '-w', 'stop')


if __name__ == '__main__':
    main()
