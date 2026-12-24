"""Installer tests never run apt/systemctl, contact ACME, or use a live database."""
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import tarfile

import pytest
from sqlalchemy import func, select

from ng.migrate import HEAD

ROOT = Path(__file__).resolve().parents[2]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'deploy/installer' / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


cli = module('accountingplus')
adapter = module('application')


@pytest.mark.parametrize('release', ['18.04', '20.04', '22.04', '26.04'])
def test_unsupported(release):
    with pytest.raises(cli.Error):
        cli.os_check({'ID': 'ubuntu', 'VERSION_ID': release}, 'x86_64', 0)


def test_supported():
    cli.os_check({'ID': 'ubuntu', 'VERSION_ID': '24.04'}, 'x86_64', 0)


@pytest.mark.parametrize('machine', ['aarch64', 'i686'])
def test_unsupported_architecture(machine):
    with pytest.raises(cli.Error, match='amd64'):
        cli.os_check({'ID': 'ubuntu', 'VERSION_ID': '24.04'}, machine, 0)


def test_privileges_and_foreign_os():
    with pytest.raises(cli.Error):
        cli.os_check({'ID': 'ubuntu', 'VERSION_ID': '24.04'}, 'x86_64', 501)
    with pytest.raises(cli.Error):
        cli.os_check({'ID': 'debian', 'VERSION_ID': '24.04'}, 'x86_64', 0)


@pytest.mark.parametrize('value', ['example.com', 'panel.example.com', '192.0.2.20', '2001:db8::10'])
def test_hosts(value):
    assert cli.host(value) == value


@pytest.mark.parametrize('value', ['https://example.com', 'localhost', 'example.com/x', 'x;reboot', 'a\n.com', '0.0.0.0', '127.0.0.1'])
def test_bad_hosts(value):
    with pytest.raises(cli.Error):
        cli.host(value)


@pytest.mark.parametrize('value', ['0', '65536', '22', '8080', '5432', 'abc'])
def test_bad_ports(value):
    with pytest.raises(cli.Error):
        cli.port(value)


def test_occupied_port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        with pytest.raises(cli.Error):
            cli.available(listener.getsockname()[1])


def test_urls_and_proxy():
    for secure, number, expected in [(False, 80, 'http://example.com'), (True, 443, 'https://example.com'),
                                      (True, 8443, 'https://example.com:8443'), (False, 8099, 'http://example.com:8099')]:
        config = dict(host='example.com', port=number, ssl=secure)
        assert cli.url(config) == expected
        site = cli.nginx(config)
        assert f'listen {number}' in site
        assert '127.0.0.1:8080' in site
        assert 'location /internal/ { deny all; }' in site
        assert 'X-Forwarded-For $remote_addr' in site
        assert ('ssl_certificate ' in site) == secure
        if secure:
            assert 'listen 80;' in site
            assert 'TLSv1.2 TLSv1.3' in site
    assert cli.url(dict(host='2001:db8::10', port=8099, ssl=False)) == 'http://[2001:db8::10]:8099'


def test_password_not_commandline_or_echo(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, 'isatty', lambda: True)
    answers = iter([' 01', ' 01'])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda _: next(answers))
    assert cli.password() == ' 01'
    monkeypatch.setattr(cli.sys.stdin, 'isatty', lambda: False)
    with pytest.raises(cli.Error):
        cli.password()


def test_password_confirmation(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, 'isatty', lambda: True)
    answers = iter(['one', 'two'])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda _: next(answers))
    with pytest.raises(cli.Error):
        cli.password()


def test_secret_permissions(tmp_path):
    secret = tmp_path / 'private'
    cli.write(secret, 'unique-secret')
    assert secret.stat().st_mode & 0o777 == 0o600
    cli.write(secret, 'replacement')
    assert secret.read_text() == 'replacement'
    assert list(tmp_path.iterdir()) == [secret]


def test_actual_migration_owner_and_empty_database(tmp_path):
    from ng.db import make_engine, make_sessions
    from ng.domain.directory import Directory
    from ng.models import Admin, AdminToken
    from ng.security.secrets import FileSecretStore
    config = tmp_path / 'config'
    config.mkdir()
    state = tmp_path / 'state'
    config.joinpath('database.url').write_text('sqlite:///' + str(tmp_path / 'app.sqlite'))
    result = adapter.execute('initialize', {'username': 'chosen-owner', 'password': '001'}, config, state)
    assert result['fresh']
    counts = adapter.execute('check', {}, config, state)
    assert counts['schema'] == HEAD
    assert counts['counts'] == dict(admins=1, customers=0, groups=0, nas=0, sessions=0, resellers=0)
    engine = make_engine(config.joinpath('database.url').read_text())
    sessions = make_sessions(engine)
    directory = Directory(sessions, FileSecretStore(state / 'secrets'))
    assert directory.actor(directory.login('chosen-owner', '001')).role == 'owner'
    adapter.execute('reset-password', {'username': 'chosen-owner', 'password': 'new-password'}, config, state)
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(AdminToken)) == 0
        assert db.scalar(select(Admin)).username == 'chosen-owner'
    assert directory.actor(directory.login('chosen-owner', 'new-password')).role == 'owner'
    with pytest.raises(ValueError, match='fresh_database_not_empty'):
        adapter.execute('initialize', {'username': 'duplicate', 'password': 'x'}, config, state)
    engine.dispose()


def test_systemd_safeguards():
    service = cli.api_unit()
    assert 'User=accountingplus' in service
    assert 'NG_RAS_REMOTE' not in service                     # no global remote-operations switch any more
    assert 'NG_TELEGRAM_REMOTE=0' in service
    assert 'NoNewPrivileges=true' in service
    assert 'ProtectSystem=strict' in service
    assert 'UMask=0077' in service


def test_telegram_units_are_opt_in_and_guard_schema_rollback(tmp_path, monkeypatch):
    import shlex
    import subprocess
    import sys
    current = tmp_path / 'current'
    current.mkdir()
    monkeypatch.setattr(cli, 'ROOT', tmp_path)
    units = cli.telegram_units()
    assert not set(units).intersection(cli.SERVICES)
    assert 'User=accountingplus' in units[cli.TELEGRAM]
    assert '-m ng.telegram.run' in units[cli.TELEGRAM]
    assert 'NG_TELEGRAM_REMOTE=1' in units[cli.TELEGRAM]
    assert '-m ng.telegram.vpn_helper serve --app-user accountingplus' in units[cli.TELEGRAM_VPN]
    for unit in units.values():
        assert 'l2tp' not in unit.lower()
        assert 'forward' not in unit.lower()
        condition = next(line.removeprefix('ExecCondition=') for line in unit.splitlines()
                         if line.startswith('ExecCondition='))
        for schema, expected in (('54', 1), ('55', 0)):
            (current / 'release.json').write_text(json.dumps(dict(schema=schema)))
            assert subprocess.run([sys.executable, *shlex.split(condition)[1:]], check=False).returncode == expected


def test_proxy_health_waits_for_nginx_to_replace_stale_frontend(monkeypatch):
    responses = iter((b'old health reply', b'old index', b'ok', b'current index'))
    waits = []
    monkeypatch.setattr(cli, 'run', lambda *_: next(responses))
    monkeypatch.setattr(cli.time, 'sleep', waits.append)
    assert cli.proxy_index(['curl'], 'https://example.test', b'current index') == b'current index'
    assert waits == [1]


def test_nginx_rollback(tmp_path, monkeypatch):
    site = tmp_path / 'site'
    link = tmp_path / 'link'
    site.write_text('previous')
    monkeypatch.setattr(cli, 'SITE', site)
    monkeypatch.setattr(cli, 'LINK', link)
    calls = []
    def run(argv, **_):
        calls.append(argv)
        if len(calls) == 1:
            raise cli.Error('new syntax rejected')
        return b''
    monkeypatch.setattr(cli, 'run', run)
    with pytest.raises(cli.Error):
        cli.apply_nginx('broken')
    assert site.read_text() == 'previous'
    assert len(calls) == 3


def test_distribution_checksums_and_inventory(tmp_path):
    (tmp_path / 'frontend/dist').mkdir(parents=True)
    index = tmp_path / 'frontend/dist/index.html'
    index.write_text('real-build')
    manifest = dict(format=1, application_commit='a' * 40, ubuntu=['24.04'], architectures=['amd64'],
                    schema='32', installer_dirty=False,
                    files={'frontend/dist/index.html': cli.digest(index)})
    (tmp_path / 'release.json').write_text(json.dumps(manifest))
    assert cli.verify_release(tmp_path)['application_commit'] == 'a' * 40
    (tmp_path / 'release.json').write_text(json.dumps(dict(manifest, architectures=['arm64'])))
    with pytest.raises(cli.Error, match='Unsupported'):
        cli.verify_release(tmp_path)
    (tmp_path / 'release.json').write_text(json.dumps(dict(manifest, architectures=['amd64', 'arm64'])))
    assert cli.verify_release(tmp_path)['application_commit'] == 'a' * 40
    (tmp_path / 'release.json').write_text(json.dumps(manifest))
    index.write_text('tampered')
    with pytest.raises(cli.Error):
        cli.verify_release(tmp_path)
    index.write_text('real-build')
    (tmp_path / 'untracked-secret').write_text('forbidden')
    with pytest.raises(cli.Error):
        cli.verify_release(tmp_path)


def test_unsafe_archive_and_unapproved_checksum(tmp_path):
    archive = tmp_path / 'evil.tar'
    with tarfile.open(archive, 'w') as stream:
        item = tarfile.TarInfo('../escape')
        item.size = 1
        stream.addfile(item, io.BytesIO(b'x'))
    with pytest.raises(cli.Error, match='Unsafe'):
        cli.unpack(archive, cli.digest(archive), tmp_path / 'output')
    with pytest.raises(cli.Error, match='approved SHA'):
        cli.unpack(archive, '0' * 64, tmp_path / 'output')


def test_upgrade_requires_approved_digest(monkeypatch):
    with pytest.raises(cli.Error, match='independently approved'):
        cli.upgrade({}, None, None, None)


def test_noninteractive_apt_and_policy_restore(tmp_path, monkeypatch):
    # Run the real dependency stage against redirected paths and a recording process adapter.
    commands = []
    monkeypatch.setattr(cli, 'run', lambda argv, **kwargs: commands.append((argv, kwargs)) or b'')
    for name in ('ROOT', 'META', 'ETC', 'STATE'):
        monkeypatch.setattr(cli, name, tmp_path / name)
    original = cli.Path
    policy = tmp_path / 'policy-rc.d'
    policy.write_text('old-policy')
    policy.chmod(0o755)
    monkeypatch.setattr(cli, 'Path', lambda value: policy if value == '/usr/sbin/policy-rc.d' else original(value))
    cli.dependencies(55)
    apt = next((argv, kwargs) for argv, kwargs in commands if argv[:2] == ['apt-get', 'install'])
    assert '-y' in apt[0]
    assert 'wireguard-tools' in apt[0]
    assert '--no-install-recommends' in apt[0]
    assert apt[1]['env']['DEBIAN_FRONTEND'] == 'noninteractive'
    assert policy.read_text() == 'old-policy'


def test_no_production_targets_or_demo_seeding():
    code = (ROOT / 'deploy/installer/accountingplus.py').read_text()
    for forbidden in ('panel.example.invalid', '192.0.2.10', '192.0.2.30', 'deploy/radius/seed.py', 'radtest.password'):
        assert forbidden not in code


def test_release_secret_scan(tmp_path):
    builder = module('build')
    source = tmp_path / 'safe.py'
    source.write_text("HEADER = '-----BEGIN OPENSSH PRIVATE KEY-----'\n")
    builder.scan_payload(tmp_path)
    (tmp_path / 'database.sqlite').write_bytes(b'not-for-distribution')
    with pytest.raises(ValueError, match='Forbidden'):
        builder.scan_payload(tmp_path)
    (tmp_path / 'database.sqlite').unlink()
    source.write_text('-----BEGIN PRIVATE KEY-----\n' + 'A' * 50)
    with pytest.raises(ValueError, match='credential'):
        builder.scan_payload(tmp_path)


def test_configuration_archive_rejects_escape_but_keeps_acme_links(tmp_path):
    archive = tmp_path / 'config.tar'
    with tarfile.open(archive, 'w') as stream:
        item = tarfile.TarInfo('etc/letsencrypt/live/example.com/fullchain.pem')
        item.type = tarfile.SYMTYPE
        item.linkname = '../../archive/example.com/fullchain1.pem'
        stream.addfile(item)
    cli.validate_configuration_archive(archive)
    with tarfile.open(archive, 'w') as stream:
        item = tarfile.TarInfo('etc/vpnplus-nextgen/database.url')
        item.type = tarfile.SYMTYPE
        item.linkname = '/etc/shadow'
        stream.addfile(item)
    with pytest.raises(cli.Error, match='symlink'):
        cli.validate_configuration_archive(archive)


def test_rerun_is_refused_without_mutation(tmp_path, monkeypatch):
    existing = tmp_path / 'application'
    existing.mkdir()
    (existing / 'keep').write_text('existing data')
    monkeypatch.setattr(cli, 'ROOT', existing)
    monkeypatch.setattr(cli, 'os_check', lambda: None)
    monkeypatch.setattr(cli.shutil, 'disk_usage', lambda _: type('Usage', (), {'free': 10 * 1024**3})())
    # Redirect the Linux memory read for this macOS test only.
    real_path = cli.Path
    memory = tmp_path / 'meminfo'
    memory.write_text('MemTotal: 2000000 kB\n')
    monkeypatch.setattr(cli, 'Path', lambda x: memory if x == '/proc/meminfo' else real_path(x))
    with pytest.raises(cli.Error, match='Existing installation'):
        cli.preflight(dict(host='example.com', port=8099, ssl=False))
    assert (existing / 'keep').read_text() == 'existing data'


def test_database_unique_credentials_and_no_default_owner(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'ETC', tmp_path)
    sql = []
    monkeypatch.setattr(cli, 'psql', lambda statement, *args: sql.append(statement))
    monkeypatch.setattr(cli, 'run', lambda *args, **kwargs: b'')
    cli.database()
    first_url = (tmp_path / 'database.url').read_text()
    token = (tmp_path / 'radius.token').read_text()
    cli.database()
    assert (tmp_path / 'database.url').read_text() != first_url
    assert (tmp_path / 'radius.token').read_text() != token
    assert 'NOSUPERUSER CREATEDB NOCREATEROLE' in sql[0]
    assert all((tmp_path / name).stat().st_mode & 0o777 == 0o600 for name in ('database.url', 'radius.token'))


def test_backup_real_archive_preserves_secrets_and_checksums(tmp_path, monkeypatch):
    etc, state, meta = [tmp_path / name for name in ('etc', 'state', 'meta')]
    etc.mkdir()
    state.mkdir()
    cli.write(etc / 'database.url', 'local-test-database')
    cli.write(state / 'secret-value', 'local-test-secret')
    monkeypatch.setattr(cli, 'ETC', etc)
    monkeypatch.setattr(cli, 'STATE', state)
    monkeypatch.setattr(cli, 'META', meta)
    monkeypatch.setattr(cli, 'SITE', tmp_path / 'site')
    monkeypatch.setattr(cli, 'validate_configuration_archive', lambda _: None)
    monkeypatch.setattr(cli.subprocess, 'run', lambda *args, **kwargs: type('Result', (), {'returncode': 1})())
    monkeypatch.setattr(cli, 'run', lambda argv, **kwargs: b'fake-postgres-dump' if 'pg_dump' in argv else b'')
    result = cli.backup(dict(commit='a' * 40))
    assert result.stat().st_mode & 0o777 == 0o700
    assert (result / 'database.dump').stat().st_mode & 0o777 == 0o600
    metadata = cli.verify_backup(result)
    assert metadata['installation']['commit'] == 'a' * 40
    with tarfile.open(result / 'configuration.tar.gz') as archive:
        assert any(item.name.endswith('secret-value') for item in archive.getmembers())
    (result / 'database.dump').write_bytes(b'tampered')
    with pytest.raises(cli.Error, match='checksum'):
        cli.verify_backup(result)


def test_web_health_failure_restores_previous_config(tmp_path, monkeypatch):
    site = tmp_path / 'site'
    site.write_text('known good configuration')
    monkeypatch.setattr(cli, 'SITE', site)
    monkeypatch.setattr(cli, 'available', lambda _: None)
    applied = []
    monkeypatch.setattr(cli, 'apply_nginx', applied.append)
    monkeypatch.setattr(cli, 'dns_check', lambda _: None)
    monkeypatch.setattr(cli, 'health', lambda _: (_ for _ in ()).throw(cli.Error('health failed')))
    config = dict(host='old.example.com', port=8099, ssl=False)
    with pytest.raises(cli.Error):
        cli.change_web(config, dict(config, host='new.example.com'))
    assert applied[-1] == 'known good configuration'


def test_acme_failure_never_claims_ssl(tmp_path, monkeypatch):
    real_path = cli.Path
    monkeypatch.setattr(cli, 'Path', lambda name: tmp_path if name == '/var/lib/accountingplus-acme' else real_path(name))
    monkeypatch.setattr(cli.secrets, 'token_hex', lambda _: 'challenge-token')
    monkeypatch.setattr(cli, 'request', lambda _: b'challenge-token')
    monkeypatch.setattr(cli, 'run', lambda *args, **kwargs: (_ for _ in ()).throw(cli.Error('ACME rejected')))
    with pytest.raises(cli.Error, match='ACME issuance failed'):
        cli.certificate(dict(host='example.com', email='owner@example.com'))
    assert not (tmp_path / '.well-known/acme-challenge/challenge-token').exists()


@pytest.mark.parametrize('dry_run_fails', [False, True])
def test_renew_rehearses_deploy_hook_before_live_renewal(monkeypatch, dry_run_fails):
    from argparse import Namespace

    config = dict(host='example.com', ssl=True)
    renewal = ['certbot', 'renew', '--cert-name', config['host']]
    dry_run = [*renewal, '--dry-run', '--run-deploy-hooks']
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if dry_run_fails:
            raise cli.Error('staging validation failed')

    monkeypatch.setattr(cli, 'load', lambda: config)
    monkeypatch.setattr(cli, 'run', run)
    monkeypatch.setattr(cli, 'health', calls.append)
    if dry_run_fails:
        with pytest.raises(cli.Error, match='staging validation failed'):
            cli.manage(Namespace(command='renew'))
        assert calls == [dry_run]
    else:
        cli.manage(Namespace(command='renew'))
        assert calls == [dry_run, renewal, config]


def test_upgrade_schema_acknowledgement_precedes_backup(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'ROOT', tmp_path)
    monkeypatch.setattr(cli, 'unpack', lambda *_: dict(schema='33'))
    monkeypatch.setattr(cli, 'app', lambda *_: dict(schema='32'))
    monkeypatch.setattr(cli.shutil, 'disk_usage', lambda _: type('Usage', (), {'free': 10 * 1024**3})())
    monkeypatch.setattr(cli, 'backup', lambda _: pytest.fail('backup must not start without acknowledgement'))
    with pytest.raises(cli.Error, match='--ack-migration 32:33'):
        cli.upgrade({}, tmp_path / 'release.tar.gz', 'a' * 64, None)


def test_dns_all_records_must_point_here(monkeypatch):
    monkeypatch.setattr(cli.socket, 'getaddrinfo', lambda *_: [(None, None, None, None, ('192.0.2.10', 0)), (None, None, None, None, ('192.0.2.11', 0))])
    monkeypatch.setattr(cli, 'run', lambda *_: b'192.0.2.10\n')
    with pytest.raises(cli.Error, match='Every A/AAAA'):
        cli.dns_check(dict(host='panel.example.com'))
    monkeypatch.setattr(cli, 'run', lambda *_: b'192.0.2.10 192.0.2.11\n')
    cli.dns_check(dict(host='panel.example.com'))


def test_dns_resolution_error_explains_the_panel_hostname_problem(monkeypatch):
    def unavailable(*_):
        raise socket.gaierror(socket.EAI_NONAME, 'name or service not known')

    monkeypatch.setattr(cli.socket, 'getaddrinfo', unavailable)
    with pytest.raises(cli.Error, match='does not resolve'):
        cli.dns_check(dict(host='panel.example.com'))


def test_backup_scheduler_is_installed_without_activating_a_schedule():
    service, timer = cli.backup_units()
    assert 'Type=oneshot' in service
    assert '-m ng.backup.scheduled' in service
    assert 'User=accountingplus' in service
    assert 'Restart=on-failure' not in service
    assert 'OnCalendar=hourly' in timer
    assert 'Persistent=true' in timer
    assert cli.BACKUP_TIMER in cli.WRITERS
    assert cli.BACKUP_SERVICE in cli.WRITERS


def test_dirty_candidate_is_rejected(tmp_path):
    (tmp_path / 'frontend/dist').mkdir(parents=True)
    index = tmp_path / 'frontend/dist/index.html'
    index.write_text('frontend')
    (tmp_path / 'release.json').write_text(json.dumps(dict(format=1, application_commit='a' * 40,
        schema='32', ubuntu=['24.04'], architectures=['amd64'], installer_dirty=True,
        files={'frontend/dist/index.html': cli.digest(index)})))
    with pytest.raises(cli.Error, match='committed'):
        cli.verify_release(tmp_path)


def test_restore_rejects_unknown_code_before_touching_database(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'ROOT', tmp_path)
    monkeypatch.setattr(cli, 'verify_backup', lambda _: dict(installation=dict(commit='a' * 40)))
    monkeypatch.setattr(cli, 'backup', lambda _: pytest.fail('must not change current state'))
    with pytest.raises(cli.Error, match='Matching application release'):
        cli.restore(dict(commit='b' * 40), tmp_path / 'backup')


def test_upgrade_rehearsal_failure_never_migrates_live_database(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'ROOT', tmp_path)
    monkeypatch.setattr(cli, 'unpack', lambda *_: dict(schema='32', application_commit='a' * 40))
    monkeypatch.setattr(cli.shutil, 'disk_usage', lambda _: type('Usage', (), {'free': 10 * 1024**3})())
    actions = []
    monkeypatch.setattr(cli, 'app', lambda release, action: actions.append(action) or dict(schema='32'))
    monkeypatch.setattr(cli, 'confirm', lambda _: None)
    recovery = tmp_path / 'backup'
    recovery.mkdir()
    (recovery / 'database.dump').write_bytes(b'lab dump')
    monkeypatch.setattr(cli, 'backup', lambda _: recovery)
    monkeypatch.setattr(cli, 'install_release', lambda *_: tmp_path / 'candidate')
    statements = []
    monkeypatch.setattr(cli, 'psql', lambda value: statements.append(value))
    def failed_restore(argv, **kwargs):
        raise cli.Error('rehearsal failed')
    monkeypatch.setattr(cli, 'run', failed_restore)
    with pytest.raises(cli.Error, match='rehearsal failed'):
        cli.upgrade(dict(commit='b' * 40), tmp_path / 'archive', 'c' * 64, None)
    assert actions == ['check']
    assert statements[0].startswith('CREATE DATABASE accountingplus_rehearsal_')
    assert statements[-1].startswith('DROP DATABASE IF EXISTS accountingplus_rehearsal_')


def test_dependency_lock_matches_actual_application_metadata():
    import tomllib
    builder = module('build')
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']
    fingerprint = builder.dependency_fingerprint(project)
    assert '# Dependency metadata SHA-256: ' + fingerprint in (ROOT / 'deploy/installer/requirements.lock').read_text().splitlines()
    changed = dict(project, dependencies=project['dependencies'] + ['different-dependency==1'])
    assert builder.dependency_fingerprint(changed) != fingerprint


def test_release_rejects_extra_symlink_directory(tmp_path):
    (tmp_path / 'frontend/dist').mkdir(parents=True)
    index = tmp_path / 'frontend/dist/index.html'
    index.write_text('frontend')
    (tmp_path / 'release.json').write_text(json.dumps(dict(format=1, application_commit='a' * 40,
        schema='32', ubuntu=['24.04'], architectures=['amd64'], installer_dirty=False,
        files={'frontend/dist/index.html': cli.digest(index)})))
    (tmp_path / 'unexpected-link').symlink_to('/tmp', target_is_directory=True)
    with pytest.raises(cli.Error, match='symlinks'):
        cli.verify_release(tmp_path)



def test_the_installer_does_not_depend_on_the_callers_umask():
    """A hardened umask (077) made the release unreadable to the service user: the fresh install failed at "Creating the Administrator
    account" (found by the clean-container install of 2026-12-10). main() now sets 022; secrets keep their explicit modes."""
    import inspect
    source = inspect.getsource(cli.main)
    assert "os.umask(0o022)" in source.split("parser =")[0]
    assert "os.fchmod(fd, mode)" in inspect.getsource(cli.write)


def test_a_backup_domain_shares_the_site_and_the_certificate(tmp_path, monkeypatch):
    config = dict(host='panel.example.com', backup_host='backup.example.com', port=443, ssl=True)
    site = cli.nginx(config)
    assert 'server_name panel.example.com backup.example.com;' in site and '/etc/letsencrypt/live/panel.example.com/fullchain.pem' in site
    assert cli.names(dict(config, backup_host='')) == ['panel.example.com']
    path = tmp_path / 'answers.json'
    path.write_text(json.dumps({'host': 'panel.example.com', 'backup_host': 'backup.example.com', 'ssl': True, 'accept_acme_terms': True,
                                'owner': 'admin', 'owner_password': 'long-enough-1'}))
    path.chmod(0o600)
    monkeypatch.setattr(cli.os, 'fstat', lambda fd: os.stat_result((0o100600, 0, 0, 0, 0, 0, 200, 0, 0, 0)))
    settings, _secret = cli.unattended(path)
    assert settings['backup_host'] == 'backup.example.com' and settings['email'] == ''          # the ACME contact is optional now


def test_a_release_is_downloaded_only_when_github_and_sha256sums_agree(tmp_path, monkeypatch):
    body = b'archive-bytes'
    good = cli.hashlib.sha256(body).hexdigest()
    name = 'accountingplus-' + 'a' * 12 + '-installer-' + 'a' * 12 + '-rc.tar.gz'
    item = {'assets': [{'name': name, 'digest': 'sha256:' + good, 'browser_download_url': 'https://x/archive'},
                       {'name': 'SHA256SUMS', 'browser_download_url': 'https://x/sums'}]}

    class Answer(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False
    monkeypatch.setattr(cli.urllib.request, 'urlopen', lambda req, timeout=0: Answer(body))
    for listed, ok in ((good, True), ('0' * 64, False)):
        monkeypatch.setattr(cli, 'request', lambda url, listed=listed: f'{listed}  {name}\n'.encode())
        if ok:
            assert cli.download_release(item, tmp_path) == (tmp_path / name, good)
        else:
            with pytest.raises(cli.Error, match='disagree'):
                cli.download_release(item, tmp_path)


def test_a_reserved_domain_is_recorded_without_dns_and_announced_to_the_app(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'META', tmp_path / 'meta')
    monkeypatch.setattr(cli, 'STATE', tmp_path / 'state')
    (tmp_path / 'state').mkdir()
    monkeypatch.setattr(cli.socket, 'getaddrinfo', lambda *a: (_ for _ in ()).throw(AssertionError('no DNS lookup for a reserved domain')))
    config = dict(host='panel.example.com', backup_host='', port=443, ssl=True)
    cli.set_reserved(config, 'spare.example.org')
    assert json.loads((tmp_path / 'state/domains.json').read_text()) == {'primary': 'panel.example.com', 'backup': '', 'reserved': 'spare.example.org'}
    assert cli.load()['reserved_host'] == 'spare.example.org'
    with pytest.raises(cli.Error):
        cli.set_reserved(config, 'panel.example.com')
    units = cli.builder_units()
    service = units['accountingplus-android-builder.service']
    assert 'User=apbuilder' in service and 'Nice=19' in service and 'MemoryMax=4G' in service and 'ProtectSystem=strict' in service
