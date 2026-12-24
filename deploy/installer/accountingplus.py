#!/usr/bin/env python3
"""Fresh-host installer and root-only management CLI; no production SSH support."""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path('/opt/accountingplus')
ETC = Path('/etc/vpnplus-nextgen')
STATE = Path('/var/lib/vpnplus-nextgen')
META = Path('/var/lib/accountingplus-installer')
SITE = Path('/etc/nginx/sites-available/accountingplus')
LINK = Path('/etc/nginx/sites-enabled/accountingplus')
UNIT = 'accountingplus-api'
RADIUS_AGENT = 'accountingplus-radius-agent'
BACKUP_TIMER = 'accountingplus-backup.timer'
BACKUP_SERVICE = 'accountingplus-backup.service'
TELEGRAM = 'accountingplus-telegram.service'
TELEGRAM_VPN = 'accountingplus-telegram-vpn.service'
TELEGRAM_SERVICES = (TELEGRAM_VPN, TELEGRAM)
UNIT_DIR = Path('/etc/systemd/system')
SERVICES = (UNIT, RADIUS_AGENT, 'freeradius', 'nginx', BACKUP_TIMER)
WRITERS = (UNIT, RADIUS_AGENT, 'freeradius', BACKUP_TIMER, BACKUP_SERVICE)
SUPPORTED = {'24.04'}
MIN_DISK = 4 * 1024**3
MIN_MEMORY = 1024**3
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
PACKAGES = ['acl', 'python3.12', 'python3.12-venv', 'postgresql-16', 'postgresql-client-16',
            'nginx', 'freeradius', 'freeradius-utils', 'freeradius-postgresql', 'ca-certificates', 'curl', 'certbot']
WIREGUARD_PACKAGES = ['iproute2', 'wireguard-tools']
GITHUB_REPO = 'VIPserver-Team/AccountingPlus-Panel'
ANDROID = Path('/var/lib/accountingplus-android')           # the optional Android App Builder: kit, offline toolchain, signing key, work area
ANDROID_TAG = 'android-builder-1'                           # the GitHub release that holds the Android source kit and its offline toolchain
BUILDER = 'accountingplus-android-builder'
LOG = Path('/var/log/accountingplus-install.log')
_TTY = sys.stdout.isatty()
GREEN, YELLOW, RED, CYAN, MAGENTA, BOLD, RESET = (('\033[32m', '\033[33m', '\033[31m', '\033[36m', '\033[35m', '\033[1m', '\033[0m')
                                                  if _TTY else ('',) * 7)
LOGO = r'''
     _                             _   _             ____  _
    / \   ___ ___ ___  _   _ _ __ | |_(_)_ __   __ _|  _ \| |_   _ ___
   / _ \ / __/ __/ _ \| | | | '_ \| __| | '_ \ / _` | |_) | | | | / __|
  / ___ \ (_| (_| (_) | |_| | | | | |_| | | | | (_| |  __/| | |_| \__ \
 /_/   \_\___\___\___/ \__,_|_| |_|\__|_|_| |_|\__, |_|   |_|\__,_|___/
                                              |___/   by VIPServer Team
'''


def say(text, color=GREEN):
    print(color + text + RESET)


def log(text):
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(os.open(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), 'a') as stream:
            stream.write(dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ ') + text + '\n')
    except OSError:
        pass


class Error(RuntimeError):
    pass


def run(argv, *, data=None, env=None, timeout=900):
    """Never log command input/output: database and authentication responses can be sensitive."""
    result = subprocess.run([str(x) for x in argv], input=data, capture_output=True,
                            env=env, timeout=timeout, check=False)
    name = Path(str(argv[0])).name
    log(f'{name} {str(argv[1]) if len(argv) > 1 and name in {"apt-get", "systemctl", "certbot", "nginx", "pip", "freeradius"} else ""} exit {result.returncode}')
    if result.returncode and name in {'apt-get', 'certbot', 'pip', 'nginx', 'freeradius'}:
        log(result.stderr.decode(errors='replace')[-4000:])     # package and certificate tools print no secrets; their reason helps the operator
    if result.returncode:
        raise Error(f'{Path(str(argv[0])).name} failed (exit {result.returncode}); no sensitive output displayed.')
    return result.stdout


def write(path, value, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(value.encode() if isinstance(value, str) else value)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load():
    return json.loads((META / 'installation.json').read_text())


def save(config):
    write(META / 'installation.json', json.dumps(config, indent=2) + '\n')
    publish_domains(config)


def publish_domains(config):
    """The domains the panel announces to the app (GET /api/client/v1/endpoints). The reserved domain is listed without DNS or SSL: the app
    tries it only when every other address fails, and it becomes reachable when it is activated here."""
    if not STATE.is_dir():
        return
    primary = config['host'] if config.get('ssl') and DOMAIN.fullmatch(config['host']) else ''
    data = {'primary': primary, 'backup': config.get('backup_host') or '', 'reserved': config.get('reserved_host') or ''}
    write(STATE / 'domains.json', json.dumps(data) + '\n', 0o644)
    subprocess.run(['chown', 'accountingplus:accountingplus', str(STATE / 'domains.json')], capture_output=True)


def host(value):
    value = value.strip().lower()
    try:
        address = ipaddress.ip_address(value)
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise Error('Use a reachable server IP, not a loopback/unspecified/multicast address.')
        return str(address)
    except ValueError:
        if not DOMAIN.fullmatch(value):
            raise Error('Enter a domain name or IP, without a URL, path, or port.')
        return value


def port(value):
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise Error('Web port must be an integer.') from None
    if not 1 <= number <= 65535 or number in {22, 5432, 8080}:
        raise Error('Use a TCP port from 1 to 65535 other than SSH, PostgreSQL, or the internal API port.')
    return number


def url(config):
    name = config['host']
    if ':' in name:
        name = '[' + name + ']'
    secure = config.get('ssl', False)
    suffix = '' if config['port'] == (443 if secure else 80) else ':' + str(config['port'])
    return ('https' if secure else 'http') + '://' + name + suffix


def os_check(info=None, machine=None, uid=None):
    if info is None:
        info = platform.freedesktop_os_release()
    if info.get('ID') != 'ubuntu' or info.get('VERSION_ID') not in SUPPORTED:
        raise Error('Supported operating system: Ubuntu 24.04 LTS only.')
    if (machine or platform.machine()) != 'x86_64':
        raise Error('This installer release supports amd64 (x86_64) only.')
    if (os.geteuid() if uid is None else uid) != 0:
        raise Error('Run with sudo/root privileges.')


def available(number):
    # Reject any address-family conflict, including IPv6-only listeners.
    for family, address in ((socket.AF_INET, ('0.0.0.0', number)), (socket.AF_INET6, ('::', number))):
        if family == socket.AF_INET6 and not socket.has_ipv6:
            continue
        try:
            with socket.socket(family) as sock:
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind(address)
        except OSError:
            raise Error(f'TCP port {number} is unavailable.') from None


def password():
    if not sys.stdin.isatty():
        raise Error('Password entry requires an interactive terminal; no plaintext command-line passwords.')
    first = getpass.getpass('Enter the Administrator password: ')
    if first != getpass.getpass('Confirm the Administrator password: '):
        raise Error('Passwords do not match.')
    # Mirrors the current application policy, never introduces a different strength policy.
    if not 1 <= len(first) <= 128:
        raise Error('Application password length must be 1–128 characters.')
    return first


def confirm(message):
    if input(message + ' Type YES to continue: ').strip() != 'YES':
        raise Error('Cancelled.')


def ask(prompt, default=''):
    return input(GREEN + prompt + RESET + ' ').strip() or default


def local_addresses():
    return [value for value in run(['hostname', '-I']).decode().split()]


def server_ipv4():
    addresses = [ipaddress.ip_address(value) for value in local_addresses()]
    v4 = [a for a in addresses if a.version == 4]
    return str(next((a for a in v4 if a.is_global), v4[0] if v4 else '')) if v4 else ''


def dns_points_here(name):
    """(True, addresses) when every A/AAAA record of `name` is an address of this server."""
    try:
        found = sorted({str(ipaddress.ip_address(x[4][0])) for x in socket.getaddrinfo(name, None)})
    except socket.gaierror:
        return False, []
    return bool(found) and set(found) <= set(local_addresses()), found


def ask_domain(label, ip, optional):
    while True:
        value = ask(label).lower()
        if not value:
            return ''
        if not DOMAIN.fullmatch(value):
            say('Enter a domain name such as panel.example.com, without http://, a path or a port.', RED)
            continue
        while True:
            ok, found = dns_points_here(value)
            if ok:
                say(f'DNS OK: {value} -> {", ".join(found)}')
                return value
            say(f'DNS check failed: {value} -> {", ".join(found) or "no address"}; this server is {ip or "unknown"}.', RED)
            say('Create an A record for the domain with this server IP (a DNS proxy such as the Cloudflare orange cloud must be off).', YELLOW)
            again = ask('Press Enter to check again, type n to enter another domain' + (', or s to skip:' if optional else ':')).lower()
            if again == 'n':
                break
            if again == 's' and optional:
                return ''


def new_password():
    while True:
        first = getpass.getpass(GREEN + 'Please enter panel administrator password (hidden).\n'
                                'Press Enter to generate a strong random password: ' + RESET)
        if not first:
            alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
            return ''.join(secrets.choice(alphabet) for _ in range(16)), True
        if len(first) < 8 or len(first) > 128 or any(ord(ch) < 32 for ch in first):
            say('Use 8-128 printable characters.', RED)
            continue
        if first != getpass.getpass(GREEN + 'Confirm the password: ' + RESET):
            say('The passwords do not match.', RED)
            continue
        return first, False


def wizard(version=''):
    print(MAGENTA + BOLD + '\nAccountingPlus Installation — By VIPServer Team' + RESET)
    say(f'Version to install: {version or "unknown"}\n', CYAN)
    while True:
        username = ask('Please enter panel administrator username.\nDefault username: admin\nPress Enter to use the default username:', 'admin')
        if 1 <= len(username) <= 64 and username.lower() not in {'owner', 'administrator'} and all(31 < ord(ch) < 127 and ch != ' ' for ch in username):
            break
        say('Use 1-64 letters, digits or symbols without spaces (not "owner" or "administrator").', RED)
    print()
    secret, generated = new_password()
    print()
    ip = server_ipv4()
    say(f'Server IPv4: {ip or "not found"}', CYAN)
    name = ask_domain('Please enter the panel domain (for example panel.example.com).\nPress Enter to use the server IP without SSL:', ip, False)
    backup_name, email, secure = '', '', bool(name)
    if secure:
        backup_name = ask_domain('Optional backup domain on this same server (both get SSL).\nPress Enter to skip:', ip, True)
        if backup_name == name:
            backup_name = ''
        while True:
            email = ask("Email for Let's Encrypt expiry notices (optional, press Enter to skip):")
            if not email or (re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email) and not email.startswith('-')):
                break
            say('Invalid email.', RED)
        say("Let's Encrypt issues the free certificate; continuing accepts its Subscriber Agreement (https://letsencrypt.org/repository/).", YELLOW)
        if ask('Continue with SSL? [Y/n]:', 'y').lower() != 'y':
            secure, backup_name = False, ''
    elif not ip:
        raise Error('No server IPv4 address was found; enter a domain instead.')
    config = {'host': name or ip, 'backup_host': backup_name, 'port': 443 if secure else 80, 'ssl': secure, 'email': email, 'owner': username}
    return config, secret, generated


def names(config):
    return [config['host']] + ([config['backup_host']] if config.get('backup_host') else [])


def unattended(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'r') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                or info.st_size > 8192):
            raise Error('Unattended configuration must be a root-owned private regular file.')
        settings = json.load(stream)
    if not isinstance(settings, dict) or set(settings) - {
        'host', 'port', 'ssl', 'email', 'owner', 'owner_password', 'accept_acme_terms', 'backup_host',
    }:
        raise Error('Unattended configuration contains unsupported fields.')
    name = host(settings['host'])
    secure = settings.get('ssl', False)
    user, secret = settings.get('owner', 'Administrator'), settings['owner_password']
    if (type(secure) is not bool or not isinstance(user, str) or not isinstance(secret, str)
            or not 1 <= len(user.strip()) <= 64 or any(ord(ch) < 32 for ch in user + secret)
            or not 1 <= len(secret) <= 128):
        raise Error('Invalid unattended Administrator or HTTPS settings.')
    number = port(settings.get('port', 443 if secure else 80))
    email = settings.get('email', '')
    if secure and (not DOMAIN.fullmatch(name) or number == 80 or settings.get('accept_acme_terms') is not True
                   or not isinstance(email, str) or email.startswith('-')
                   or (email and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email))):
        raise Error('HTTPS requires a public domain and explicit terms acceptance (the ACME contact email is optional).')
    extra = settings.get('backup_host') or ''
    if extra and (not secure or not DOMAIN.fullmatch(host(extra))):
        raise Error('A backup domain needs HTTPS and a public domain.')
    return {'host': name, 'backup_host': host(extra) if extra else '', 'port': number, 'ssl': secure, 'email': email if secure else '', 'owner': user.strip()}, secret


def digest(path):
    result = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def verify_release(directory):
    directory = Path(directory)
    manifest = json.loads((directory / 'release.json').read_text())
    if manifest['format'] != 1 or not re.fullmatch('[0-9a-f]{40}', manifest['application_commit']):
        raise Error('Invalid release manifest.')
    # Older archived candidates declared both architectures and remain verifiable on amd64.
    if (manifest['ubuntu'] != ['24.04'] or manifest.get('architectures') not in (['amd64'], ['amd64', 'arm64'])
            or not (directory / 'frontend/dist/index.html').is_file()):
        raise Error('Unsupported or incomplete release.')
    if not str(manifest.get('schema', '')).isdigit() or manifest.get('installer_dirty'):
        raise Error('Release schema must be valid and installer source must be committed.')
    files = manifest['files']
    if any(path.is_symlink() for path in directory.rglob('*')):
        raise Error('Release payload may not contain symlinks.')
    actual = {str(p.relative_to(directory)) for p in directory.rglob('*') if p.is_file()}
    if actual != set(files) | {'release.json'}:
        raise Error('Release file inventory mismatch.')
    for name, expected in files.items():
        path = directory / name
        if Path(name).is_absolute() or '..' in Path(name).parts or path.is_symlink() or digest(path) != expected:
            raise Error('Release checksum/path mismatch.')
    return manifest


def unpack(archive, expected, destination):
    if not re.fullmatch('[0-9a-f]{64}', expected or '') or digest(archive) != expected:
        raise Error('Archive must match its independently approved SHA-256 checksum.')
    with tarfile.open(archive) as source:
        members = source.getmembers()
        if len(members) > 50000 or sum(m.size for m in members) > 2 * 1024**3:
            raise Error('Release archive exceeds limits.')
        for item in members:
            if item.name.startswith('/') or '..' in Path(item.name).parts or not (item.isfile() or item.isdir()):
                raise Error('Unsafe release archive member.')
        source.extractall(destination, members=members, filter='data')
    return verify_release(destination)


def preflight(config):
    os_check()
    if shutil.disk_usage('/').free < MIN_DISK:
        raise Error('At least 4 GiB free disk space is required.')
    memory = int(re.search(r'MemTotal:\s+(\d+)', Path('/proc/meminfo').read_text()).group(1)) * 1024
    if memory < MIN_MEMORY:
        raise Error('At least 1 GiB RAM is required.')
    protected = (ROOT, ETC, STATE, META, SITE, LINK, Path('/usr/local/bin/accountingplus'),
                 Path('/usr/local/lib/accountingplus'), Path('/usr/local/lib/vpnplus-nextgen'))
    protected += tuple(UNIT_DIR / name for name in (UNIT + '.service', RADIUS_AGENT + '.service', BACKUP_SERVICE, BACKUP_TIMER, *TELEGRAM_SERVICES))
    for path in protected:
        if path.exists() or path.is_symlink():
            raise Error(f'Existing installation/configuration detected at {path}; use management/recovery, not fresh install.')
    if subprocess.run(['id', '-u', 'accountingplus'], capture_output=True).returncode == 0:
        raise Error('An accountingplus system user already exists; inspect the existing installation first.')
    for name in ('nginx', 'postgresql', 'freeradius', UNIT):
        result = subprocess.run(['systemctl', 'is-active', name], capture_output=True)
        if result.returncode == 0:
            raise Error(f'Existing active {name} conflicts with a fresh installation. Use a clean host.')
    for number in {config['port'], 80, 8080, 5432}:
        available(number)
    # Existing stopped databases/configs also count as nonempty: never initialize over them.
    for path in ('/etc/postgresql', '/var/lib/postgresql', '/etc/freeradius/3.0', '/etc/nginx'):
        if Path(path).exists():
            raise Error(f'Existing {path}; use a genuinely clean server.')
    if not Path('/run/systemd/system').is_dir():
        raise Error('A booted systemd Ubuntu server/VM is required; a basic container is insufficient.')
    for repository in ('archive.ubuntu.com', 'pypi.org'):
        try:
            socket.getaddrinfo(repository, 443)
        except socket.gaierror:
            raise Error(f'Cannot resolve {repository}. Check the server DNS before installing dependencies.') from None
    dns_check(config)


def dns_check(config):
    for value in names(config):
        try:
            addresses = {str(ipaddress.ip_address(x[4][0])) for x in socket.getaddrinfo(value, None)}
        except socket.gaierror:
            raise Error(f'{value} does not resolve. Set its A/AAAA records or choose a local server IP.') from None
        local = {str(ipaddress.ip_address(item)) for item in local_addresses()}
        if not addresses or not addresses <= local:
            raise Error(f'Every A/AAAA record of {value} must point to an address on this server. Fix DNS first; NAT/proxy setups require separate verification.')


def install_packages(packages):
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='a')
    run(['apt-get', 'update'], env=env)
    policy = Path('/usr/sbin/policy-rc.d')
    previous = policy.read_bytes() if policy.exists() else None
    previous_mode = policy.stat().st_mode & 0o777 if policy.exists() else None
    try:
        # Packages must not expose their default listeners before our configuration is written.
        write(policy, '#!/bin/sh\nexit 101\n', 0o755)
        run(['apt-get', 'install', '-y', '--no-install-recommends', *packages], env=env)
    finally:
        if previous is None:
            policy.unlink(missing_ok=True)
        else:
            write(policy, previous, previous_mode)


def dependencies(schema):
    install_packages(PACKAGES + (WIREGUARD_PACKAGES if schema >= 55 else []))
    run(['systemctl', 'enable', '--now', 'postgresql'])
    run(['useradd', '--system', '--home-dir', str(STATE), '--shell', '/usr/sbin/nologin', 'accountingplus'])
    for path in (ROOT, META, ETC, STATE):
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
    (ROOT / 'releases').mkdir(mode=0o755)
    ROOT.chmod(0o755)
    for name in ('secrets', 'backups'):
        (STATE / name).mkdir(mode=0o700)
    run(['chown', '-R', 'accountingplus:accountingplus', ETC, STATE])


def psql(statement, database='postgres'):
    return run(['runuser', '-u', 'postgres', '--', 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-At', '-d', database],
               data=statement.encode())


def database():
    credential = secrets.token_hex(32)
    # Generated hex only; never operator-supplied SQL identifiers/password fragments.
    # Native panel restore/import workflows create disposable staging databases.
    # CREATEDB is required by that existing architecture; superuser/role administration are not.
    psql(f"CREATE ROLE accountingplus LOGIN NOSUPERUSER CREATEDB NOCREATEROLE PASSWORD '{credential}';")
    psql('CREATE DATABASE accountingplus OWNER accountingplus;')
    psql('REVOKE ALL ON DATABASE accountingplus FROM PUBLIC;')
    psql('REVOKE CREATE ON SCHEMA public FROM PUBLIC;', 'accountingplus')
    # FreeRADIUS reaches the native RADIUS functions as its own OS user (peer authentication on the local socket, no password).
    # It may call the ng_radius entry points and nothing else: the schema migration grants exactly those to this role.
    native_radius_role()
    write(ETC / 'database.url', f'postgresql+psycopg://accountingplus:{credential}@127.0.0.1/accountingplus\n')
    write(ETC / 'radius.token', secrets.token_urlsafe(48) + '\n')
    # BackupService owns creation of backup.key using its established encryption format.
    run(['chown', '-R', 'accountingplus:accountingplus', ETC])


def install_release(source, manifest):
    release = ROOT / 'releases' / manifest['application_commit']
    if release.exists():
        raise Error('Release directory already exists; preserved for inspection.')
    shutil.copytree(source, release)
    for path in release.rglob('*'):
        if path.is_file():
            path.chmod(0o644)
        elif path.is_dir():
            path.chmod(0o755)
    release.chmod(0o755)
    run(['python3.12', '-m', 'venv', release / '.venv'])
    # Match the exact amd64 wheel tag selection used to generate the hash lock.
    # Letting pip select newer glibc-specific variants could choose an unhashed wheel.
    with tempfile.TemporaryDirectory(prefix='accountingplus-wheelhouse-') as wheelhouse:
        run([release / '.venv/bin/pip', 'download', '--require-hashes', '--only-binary=:all:',
             '--python-version', '3.12', '--implementation', 'cp', '--abi', 'cp312',
             '--platform', 'manylinux2014_x86_64', '--platform', 'manylinux_2_28_x86_64',
             '--dest', wheelhouse, '-r', release / 'requirements.lock'])
        run([release / '.venv/bin/pip', 'install', '--no-index', '--find-links', wheelhouse,
             '--only-binary=:all:', '--require-hashes', '-r', release / 'requirements.lock'])
    run([release / '.venv/bin/pip', 'install', '--no-deps', '--no-build-isolation', release])
    run([release / '.venv/bin/pip', 'check'])
    return release


def app(release, action, data=None):
    output = run(['runuser', '-u', 'accountingplus', '--', release / '.venv/bin/python',
                  release / 'deploy/installer/application.py', action], data=json.dumps(data or {}).encode())
    return json.loads(output)


def activate(release):
    tmp = ROOT / 'next'
    tmp.symlink_to(release)
    os.replace(tmp, ROOT / 'current')


def radius_agent_unit():
    return f'''[Unit]
Description=AccountingPlus RADIUS agent (native RADIUS path: Disconnect-Requests, credential repair)
After=network.target postgresql.service
Requires=postgresql.service
[Service]
User=accountingplus
Group=accountingplus
WorkingDirectory={ROOT}/current
Environment=PYTHONPATH={ROOT}/current/backend
ExecStart={ROOT}/current/.venv/bin/python -m ng.radius.agent
Restart=always
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={ETC} {STATE}
[Install]
WantedBy=multi-user.target
'''


def api_unit():
    return f'''[Unit]
Description=AccountingPlus API
After=network.target postgresql.service
Requires=postgresql.service
[Service]
User=accountingplus
Group=accountingplus
WorkingDirectory={ROOT}/current
Environment=NG_OPS_BACKGROUND=1
Environment=NG_TRUST_PROXY=1
Environment=NG_TELEGRAM_REMOTE=0
Environment=PYTHONPATH={ROOT}/current/backend
ExecStart={ROOT}/current/.venv/bin/python -m ng.api.serve
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={ETC} {STATE}
[Install]
WantedBy=multi-user.target
'''


def backup_units():
    service = api_unit().replace('Description=AccountingPlus API', 'Description=AccountingPlus scheduled backup')
    service = service.replace('ExecStart=' + str(ROOT) + '/current/.venv/bin/python -m ng.api.serve',
                              'Type=oneshot\nExecStart=' + str(ROOT) + '/current/.venv/bin/python -m ng.backup.scheduled')
    service = service.replace('Restart=on-failure\nRestartSec=3\n', '')
    timer = '''[Unit]
Description=AccountingPlus hourly backup schedule check
[Timer]
OnCalendar=hourly
Persistent=true
RandomizedDelaySec=10min
[Install]
WantedBy=timers.target
'''
    return service, timer


def telegram_units():
    # An older release can still be restored. Its Telegram processes must never start.
    guard = (f'ExecCondition=/usr/bin/python3 -c "import json; '
             f'raise SystemExit(int(json.load(open(\'{ROOT}/current/release.json\'))[\'schema\']) < 55)"')
    bot = api_unit().replace('Description=AccountingPlus API', 'Description=AccountingPlus Telegram worker')
    bot = bot.replace('After=network.target postgresql.service',
                      f'After=network.target postgresql.service {UNIT}.service {TELEGRAM_VPN}')
    bot = bot.replace('Environment=NG_OPS_BACKGROUND=1\n', '').replace('NG_TELEGRAM_REMOTE=0', 'NG_TELEGRAM_REMOTE=1')
    bot = bot.replace('ExecStart=', guard + '\nExecStart=').replace(' -m ng.api.serve', ' -m ng.telegram.run')
    helper = f'''[Unit]
Description=AccountingPlus Telegram WireGuard helper
Wants=network-online.target
After=network-online.target
[Service]
User=root
WorkingDirectory={ROOT}/current
Environment=PYTHONPATH={ROOT}/current/backend
{guard}
ExecStart={ROOT}/current/.venv/bin/python -m ng.telegram.vpn_helper serve --app-user accountingplus
RuntimeDirectory=vpnplus-nextgen-tgvpn
RuntimeDirectoryMode=0755
Restart=on-failure
RestartSec=5
KillMode=control-group
TimeoutStopSec=30
[Install]
WantedBy=multi-user.target
'''
    return {TELEGRAM: bot, TELEGRAM_VPN: helper}


def install_telegram_units():
    for name, content in telegram_units().items():
        path = UNIT_DIR / name
        if not path.exists() and not path.is_symlink():
            write(path, content, 0o644)


def active_telegram():
    return tuple(name for name in TELEGRAM_SERVICES
                 if subprocess.run(['systemctl', 'is-active', '--quiet', name], capture_output=True).returncode == 0)


def loaded(units):
    """The units systemd knows (an installation older than the RADIUS agent has no agent unit to stop or check)."""
    return tuple(name for name in units
                 if subprocess.run(['systemctl', 'cat', name], capture_output=True).returncode == 0)


def native_radius_files(release, *, loopback=True):
    """The native RADIUS module and site (backend/ng/radius/freeradius); ng-exec stays for the per-request fallback."""
    base = Path('/etc/freeradius/3.0')
    module = (release / 'backend/ng/radius/freeradius/mods-available/ng-native').read_text().replace('@DATABASE@', 'accountingplus')
    write(base / 'mods-available/ng-native', module, 0o640)
    run(['chown', 'root:freerad', base / 'mods-available/ng-native'])
    link = base / 'mods-enabled/ng-native'
    if not link.is_symlink():
        link.symlink_to(base / 'mods-available/ng-native')
    text = (release / 'backend/ng/radius/freeradius/sites-available/ng-native').read_text()
    if loopback:
        text = text.replace('ipaddr = *', 'ipaddr = 127.0.0.1')
    write(base / 'sites-available/ng-native', text, 0o644)
    # sites-available/ng (the Python/exec site) stays as the rollback target of `python -m ng.radius.native_install disable`
    enabled = base / 'sites-enabled/ng'
    if enabled.is_symlink() and not os.readlink(enabled).endswith('ng-native'):
        write(STATE / 'radius-native.previous', os.readlink(enabled), 0o600)
    elif not enabled.is_symlink():
        write(STATE / 'radius-native.previous', '../sites-available/ng', 0o600)
    enabled.unlink(missing_ok=True)
    enabled.symlink_to('../sites-available/ng-native')


def native_radius_role():
    psql("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'freerad') THEN "
         "CREATE ROLE freerad LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE; END IF; END $$;")
    psql('GRANT CONNECT ON DATABASE accountingplus TO freerad;')


def radius_setup(release):
    base = Path('/etc/freeradius/3.0')
    run(['systemctl', 'stop', 'freeradius'])
    target = Path('/usr/local/lib/vpnplus-nextgen')
    target.mkdir(parents=True, exist_ok=True)
    for name, path in {'bridge.py': 'backend/ng/radius/bridge.py', 'ntlm_auth.py': 'deploy/freeradius/ntlm_auth.py',
                       'eap_class.py': 'deploy/freeradius/eap_class.py'}.items():
        write(target / name, (release / path).read_bytes(), 0o644)
    for name in ('ng-exec', 'ng-eap'):
        write(base / 'mods-available' / name, (release / 'deploy/freeradius/mods-available' / name).read_bytes(), 0o644)
    # Only a clean distribution configuration reaches here; keep packaged defaults as a recovery reference.
    shutil.copytree(base, META / 'freeradius-defaults')
    for path in (base / 'sites-enabled').iterdir():
        if path.is_symlink():
            path.unlink()
    for name in ('eap',):
        path = base / 'mods-enabled' / name
        if path.is_symlink():
            path.unlink()
    for name in ('ng-exec', 'ng-eap'):
        (base / 'mods-enabled' / name).symlink_to(base / 'mods-available' / name)
    # No NAS clients are seeded; listeners are loopback-only until explicitly configured by the Owner.
    text = (release / 'deploy/freeradius/sites-available/ng').read_text().replace('ipaddr = *', 'ipaddr = 127.0.0.1')
    write(base / 'sites-available/ng', text, 0o644)
    native_radius_files(release)
    write(base / 'clients.conf', '# No NAS clients configured. Add through an explicitly authorized onboarding workflow.\n', 0o640)
    run(['chown', 'freerad:freerad', base / 'clients.conf'])
    run(['setfacl', '-m', 'u:freerad:--x', ETC])
    run(['setfacl', '-m', 'u:freerad:r--', ETC / 'radius.token'])
    run(['freeradius', '-XC'])


def nginx(config, *, challenge_only=False):
    name, number = ' '.join(names(config)), config['port']
    cert = config['host']
    listener = f'listen {number}' + (' ssl' if config['ssl'] and not challenge_only else '') + ';\n'
    listener += f'listen [::]:{number}' + (' ssl' if config['ssl'] and not challenge_only else '') + ';'
    tls = ''
    if config['ssl'] and not challenge_only:
        tls = f'''ssl_certificate /etc/letsencrypt/live/{cert}/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/{cert}/privkey.pem;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_session_tickets off;'''
    hsts = 'add_header Strict-Transport-Security "max-age=31536000" always;\n' if config['ssl'] and not challenge_only else ''
    # The panel's policy names the one inline script of the installed index.html by its hash, so this file is written again by every upgrade.
    page = ROOT / 'current/frontend/dist/index.html'
    inline = re.findall(rb'<script>(.*?)</script>', page.read_bytes(), re.S) if page.is_file() else []
    hashes = ''.join(" 'sha256-" + base64.b64encode(hashlib.sha256(code).digest()).decode() + "'" for code in inline)
    headers = f'''add_header Content-Security-Policy "default-src 'self'; script-src 'self'{hashes}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "no-referrer" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
{hsts}'''
    proxy = '''    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_http_version 1.1;
    proxy_read_timeout 600s;
    limit_req_status 429;'''
    # add_header is not inherited into a location that has its own add_header. Only ONE location has: the Telegram Mini App that takes a bot token. Telegram's web client shows
    # it in a frame, so the server-wide X-Frame-Options / CSP must not reach it; the application sends that page's own policy (frame-ancestors https://web.telegram.org only).
    # The per-address request rates below are a CPU and memory guard, not the security control (the application limits wrong answers per source). Customers of a mobile
    # carrier share addresses by the hundred, so the customer-facing rates are far above what one customer sends; only the administrator's sign-in is tight (a person types it).
    locations = f'''{headers}root {ROOT}/current/frontend/dist;
index index.html;
access_log /var/log/nginx/accountingplus.access.log ap_access;
location / {{ try_files $uri $uri/ /index.html; }}
location /internal/ {{ deny all; }}
# administrator sign-in: a person types it, and a password is hashed on every call
location = /api/agency/bot-setup {{
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
    {hsts}limit_req zone=ap_public burst=20 nodelay;
{proxy}
    client_max_body_size 64k;
}}
location = /api/login {{
    limit_req zone=ap_login burst=10 nodelay;
{proxy}
    client_max_body_size 64k;
}}
# customer sign-in (a password is hashed on every call), then the other anonymous endpoints (a lookup each); a tiny body for both
location = /api/client/v1/login {{
    limit_req zone=ap_client_login burst=100 nodelay;
{proxy}
    client_max_body_size 64k;
}}
location ~ ^/(api/client/v1/(refresh|device/challenge)|api/portal/|api/sub/|sub/|subscriptions/) {{
    limit_req zone=ap_public burst=200 nodelay;
{proxy}
    client_max_body_size 64k;
}}
# the two upload families stream to disk and may be large
location ~ ^/api/(restore/upload|imports/) {{
    limit_req zone=ap_api burst=100 nodelay;
{proxy}
    proxy_request_buffering off;
    client_max_body_size 1024m;
}}
location ~ ^/(api|sub|subscriptions|client|healthz)(/|$) {{
    limit_req zone=ap_api burst=200 nodelay;
{proxy}
    client_max_body_size 16m;
}}'''
    challenge = 'location /.well-known/acme-challenge/ { root /var/lib/accountingplus-acme; }'
    if challenge_only:
        return f'server {{ listen 80; listen [::]:80; server_name {name}; {challenge} location / {{ return 503; }} }}\n'
    zones = ('limit_req_zone $binary_remote_addr zone=ap_login:10m rate=10r/m;\n'
             'limit_req_zone $binary_remote_addr zone=ap_client_login:10m rate=600r/m;\n'
             'limit_req_zone $binary_remote_addr zone=ap_public:10m rate=3000r/m;\n'
             'limit_req_zone $binary_remote_addr zone=ap_api:10m rate=3000r/m;\n')
    # a subscription or webhook path IS the secret, so the access log gets the path without it
    zones += (r'map $request_uri $ap_logged_uri { default $uri; "~^(?<ap_prefix>/api/sub/|/sub/|/subscriptions/|/api/telegram/incoming/[^/?]+/)" $ap_prefix***; }' + '\n'
              "log_format ap_access '$remote_addr - [$time_local] \"$request_method $ap_logged_uri $server_protocol\" $status $body_bytes_sent \"$http_user_agent\"';\n")
    main = zones + f'server {{ {listener}\nserver_name {name};\n{tls}\n{locations}\n' + (challenge if not config['ssl'] else '') + '\n}\n'
    if config['ssl']:
        main += f'server {{ listen 80; listen [::]:80; server_name {name}; {challenge} location / {{ return 308 {url(config)}$request_uri; }} }}\n'
    return main


def apply_nginx(text):
    old = SITE.read_bytes() if SITE.exists() else None
    write(SITE, text, 0o644)
    try:
        if not LINK.exists():
            LINK.symlink_to(SITE)
        run(['nginx', '-t'])
        run(['systemctl', 'reload-or-restart', 'nginx'])
    except Exception:
        if old is not None:
            write(SITE, old, 0o644)
            run(['nginx', '-t'])
            run(['systemctl', 'reload-or-restart', 'nginx'])
        else:
            LINK.unlink(missing_ok=True)
            SITE.unlink(missing_ok=True)
        raise


def certificate(config):
    name = config['host']
    if not all(DOMAIN.fullmatch(value) for value in names(config)):
        raise Error('HTTPS certificate issuance requires a public domain.')
    challenge = Path('/var/lib/accountingplus-acme')
    challenge.mkdir(mode=0o755, exist_ok=True)
    # A random public HTTP probe provides an explicit preflight; ACME remains the authoritative inbound test.
    token = secrets.token_hex(12)
    path = challenge / '.well-known/acme-challenge' / token
    write(path, token, 0o644)
    for folder in (path.parent, path.parent.parent):
        folder.chmod(0o755)
    try:
        for value in names(config):
            try:
                answer = request(f'http://{value}/.well-known/acme-challenge/{token}').decode()
            except OSError:
                answer = ''
            if answer != token:
                raise Error(f'HTTP-01 preflight for {value} did not reach this server. Check its DNS A record and that inbound TCP 80 is open.')
    finally:
        path.unlink(missing_ok=True)
    contact = ['--email', config['email']] if config.get('email') else ['--register-unsafely-without-email']
    domains = [part for value in names(config) for part in ('-d', value)]
    try:
        run(['certbot', 'certonly', '--non-interactive', '--agree-tos', *contact, '--cert-name', name, '--expand',
             '--webroot', '-w', challenge, *domains], timeout=600)
    except Error:
        raise Error('ACME issuance failed. HTTP-01 requires all public DNS addresses to reach this host on TCP 80. '
                    'Inspect /var/log/letsencrypt/letsencrypt.log as root; retry with accountingplus ssl. No certificate reported active.') from None
    write('/etc/letsencrypt/renewal-hooks/deploy/accountingplus',
          '#!/bin/sh\n/usr/sbin/nginx -t && /bin/systemctl reload nginx\n', 0o700)
    run(['systemctl', 'enable', '--now', 'certbot.timer'])
    run(['certbot', 'renew', '--cert-name', name, '--dry-run'], timeout=600)


def request(address, data=None, headers=None):
    req = urllib.request.Request(address, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=20) as result:
        return result.read()


def proxy_index(curl, prefix, expected):
    # Nginx reload returns before workers have switched to the new site.
    for attempt in range(5):
        try:
            run([*curl, prefix + '/healthz'])
            index = run([*curl, prefix + '/'])
            if index != expected:
                raise Error('Frontend differs from the packaged production build.')
        except Error:
            if attempt == 4:
                raise
            time.sleep(1)
        else:
            return index


def health(config, owner_password=None):
    for service in (*SERVICES, 'postgresql'):
        run(['systemctl', 'is-active', '--quiet', service])
    result = json.loads(request('http://127.0.0.1:8080/healthz'))
    if result.get('status') != 'ok':
        raise Error('Backend health failed.')
    # The native RADIUS path as FreeRADIUS reaches it: the freerad role over the local socket.
    answer = run(['runuser', '-u', 'freerad', '--', 'psql', '-Atq', '-d', 'accountingplus', '-c', 'SELECT ng_radius.health()'])
    if not answer.decode().startswith('ok:'):
        raise Error('Native RADIUS health failed.')
    # Resolve the configured host to localhost for on-host checks without relying on hairpin routing.
    prefix = url(config)
    curl = ['curl', '--fail', '--silent', '--show-error', '--noproxy', '*', '--resolve',
            f"{config['host']}:{config['port']}:127.0.0.1"]
    index = proxy_index(curl, prefix, (ROOT / 'current/frontend/dist/index.html').read_bytes())
    for asset in re.findall(rb'(?:src|href)="(/assets/[^" ]+)"', index):
        path = asset.decode()
        content = run([*curl, prefix + path])
        if content != (ROOT / 'current/frontend/dist' / path.lstrip('/')).read_bytes():
            raise Error('Frontend asset verification failed.')
    counts = app((ROOT / 'current').resolve(), 'check')
    if owner_password is not None:
        # Check authentication through the public reverse proxy, without printing returned bearer tokens.
        body = json.dumps({'username': config['owner'], 'password': owner_password}).encode()
        result = run([*curl, '-H', 'Content-Type: application/json',
                      '--data-binary', '@-', prefix + '/api/login'], data=body)
        if not json.loads(result).get('token'):
            raise Error('Administrator authentication failed.')
    return counts


def wait_api():
    for _ in range(30):
        try:
            if json.loads(request('http://127.0.0.1:8080/healthz')).get('status') == 'ok':
                return
        except (OSError, ValueError):
            time.sleep(1)
    raise Error('API did not become healthy within 30 seconds.')


def install(source, config_file=None):
    manifest = verify_release(source)
    generated = False
    if config_file:
        config, owner_password = unattended(config_file)
    else:
        config, owner_password, generated = wizard(manifest.get('version') or manifest['application_commit'][:12])
    config['repository'] = os.environ.get('AP_REPO') or GITHUB_REPO
    print = lambda text: say(text, CYAN) if text.startswith('[') else say(text)          # noqa: A001 - the steps in colour, the rest in green
    log(f'install {manifest.get("version")} {manifest["application_commit"]} host={config["host"]} ssl={config["ssl"]}')
    print('[1/8] Preflight checks')
    preflight(config)
    # Before any changes persist a root-only recovery journal outside application paths.
    journal = Path('/var/lib/accountingplus-install-attempt.json')
    if journal.exists():
        raise Error('Previous installation attempt exists; inspect its recovery journal before retrying.')
    write(journal, json.dumps({'commit': manifest['application_commit'], 'stage': 'preflight', 'status': 'running'}))
    stage = 'dependencies'
    try:
        print('[2/8] Installing dependencies')
        dependencies(int(manifest['schema']))
        save(dict(config, status='incomplete', stage='dependencies', commit=manifest['application_commit']))
        stage = 'database'
        print('[3/8] Configuring PostgreSQL')
        database()
        save(dict(config, status='incomplete', stage='database', commit=manifest['application_commit']))
        stage = 'backend'
        print('[4/8] Installing backend')
        release = install_release(source, manifest)
        activate(release)
        save(dict(config, status='incomplete', stage='backend', commit=manifest['application_commit']))
        stage = 'web-panel'
        print('[5/8] Installing web panel')
        # The release contains a freshly built production frontend; Node is not needed on target hosts.
        default = Path('/etc/nginx/sites-enabled/default')
        default.unlink(missing_ok=True)
        write(UNIT_DIR / (UNIT + '.service'), api_unit(), 0o644)
        write(UNIT_DIR / (RADIUS_AGENT + '.service'), radius_agent_unit(), 0o644)
        backup_service, backup_timer = backup_units()
        write(UNIT_DIR / BACKUP_SERVICE, backup_service, 0o644)
        write(UNIT_DIR / BACKUP_TIMER, backup_timer, 0o644)
        if int(manifest['schema']) >= 55:
            install_telegram_units()
        radius_setup(release)
        stage = 'owner'
        print('[6/8] Creating the Administrator account')
        app(release, 'initialize', {'username': config['owner'], 'password': owner_password})
        save(dict(config, status='incomplete', stage='owner', commit=manifest['application_commit']))
        cli = Path('/usr/local/lib/accountingplus')
        shutil.copytree(release / 'deploy/installer', cli)
        write('/usr/local/bin/accountingplus', '#!/bin/sh\nexec /usr/bin/python3 /usr/local/lib/accountingplus/accountingplus.py "$@"\n', 0o755)
        write('/usr/local/bin/vip', VIP_WRAPPER, 0o755)
        run(['systemctl', 'daemon-reload'])
        install_domain_agent()
        run(['systemctl', 'enable', '--now', *SERVICES])
        wait_api()
        stage = 'domain-and-ssl'
        print('[7/8] Configuring domain and SSL')
        if config['ssl']:
            apply_nginx(nginx(config, challenge_only=True))
            try:
                certificate(config)
            except Error as exc:
                print(str(exc))
                if config_file or input('Defer SSL and use the selected port with HTTP? [y/N]: ').lower() != 'y':
                    raise
                config['ssl'] = False
        apply_nginx(nginx(config))
        stage = 'validation'
        print('[8/8] Validating installation')
        counts = health(config, owner_password)
        if int(counts['schema']) != int(manifest['schema']):
            raise Error('Initialized database schema differs from the release manifest.')
        if any(counts['counts'][name] for name in ('customers', 'groups', 'nas', 'sessions', 'resellers')):
            raise Error('Fresh installation contains unexpected data.')
        config.update(commit=manifest['application_commit'], version=manifest.get('version'), schema=counts['schema'], status='ready')
        save(config)
        write(journal, json.dumps({'commit': config['commit'], 'status': 'complete'}))
        shown = owner_password if generated else '[not displayed]'
        if not generated and sys.stdin.isatty() and ask('Display the administrator password now (shown once, never stored)? [y/N]:').lower() == 'y':
            shown = owner_password
        say(LOGO, GREEN)
        rows = [('Panel URL', url(config))] + ([('Backup URL', url(dict(config, host=config['backup_host'])))] if config.get('backup_host') else []) + [
            ('Admin Username', config['owner']), ('Admin Password', shown), ('Panel Version', config['version'] or '-'), ('Schema', config['schema']),
            ('Commit', config['commit'][:12]), ('Server IPv4', server_ipv4() or '-'), ('SSL Status', 'Active' if config['ssl'] else 'Not enabled'),
            ('Service Status', 'Running')]
        say(BOLD + 'AccountingPlus Installation Completed' + RESET)
        for label, value in rows:
            print_row(label, value, RED if label == 'Admin Password' else MAGENTA)
        if generated:
            say('The password was generated for you: write it down now. It is not saved anywhere; reset it with vip > Reset Administrator Password.', YELLOW)
        if not config['ssl']:
            say('HTTP is plaintext: use only a trusted connection or SSH forwarding until HTTPS is enabled (vip > Install SSL).', YELLOW)
        say("\nType 'vip' to open the management menu.", CYAN)
    except Exception:
        write(journal, json.dumps({'commit': manifest['application_commit'], 'status': 'failed',
                                  'failed_stage': stage,
                                  'recovery': 'Preserve data/config. Inspect journal and installation.json; see recovery guide.'}))
        raise


def backup(config, *, keep_stopped=False):
    """Quiesced local disaster-recovery bundle, including secrets; root-only, never a distribution artifact."""
    destination = META / 'backups' / dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    destination.mkdir(mode=0o700, parents=True)
    telegram = active_telegram()
    active_services = [name for name in (UNIT, RADIUS_AGENT, 'freeradius', BACKUP_TIMER)        # every writer it stops comes back, the RADIUS agent included
                       if subprocess.run(['systemctl', 'is-active', '--quiet', name], capture_output=True).returncode == 0]
    verified = False
    try:
        run(['systemctl', 'stop', *telegram, *loaded(WRITERS)])
        write(destination / 'database.dump', run(['runuser', '-u', 'postgres', '--', 'pg_dump', '-Fc', '--no-owner', '--no-acl', 'accountingplus']))
        run(['pg_restore', '--list', destination / 'database.dump'])
        with tarfile.open(destination / 'configuration.tar.gz', 'w:gz') as archive:
            for path in (ETC, STATE, Path('/etc/letsencrypt'), SITE, ANDROID / 'keys'):
                if path.exists():
                    archive.add(path, arcname=str(path).lstrip('/'), recursive=True)
        os.chmod(destination / 'configuration.tar.gz', 0o600)
        metadata = {'format': 1, 'installation': config,
                    'files': {name: digest(destination / name) for name in ('database.dump', 'configuration.tar.gz')}}
        write(destination / 'backup.json', json.dumps(metadata))
        verify_backup(destination)
        verified = True
        print('Verified root-only backup: ' + str(destination))
        return destination
    finally:
        if (active_services or telegram) and not (verified and keep_stopped):
            run(['systemctl', 'start', *active_services, *telegram])
            if UNIT in active_services:
                wait_api()


def verify_backup(directory):
    directory = Path(directory)
    metadata = json.loads((directory / 'backup.json').read_text())
    if metadata.get('format') != 1 or set(metadata['files']) != {'database.dump', 'configuration.tar.gz'}:
        raise Error('Incompatible backup.')
    for name, expected in metadata['files'].items():
        if digest(directory / name) != expected:
            raise Error('Backup checksum mismatch.')
    run(['pg_restore', '--list', directory / 'database.dump'])
    validate_configuration_archive(directory / 'configuration.tar.gz')
    return metadata


def validate_configuration_archive(path):
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            name = Path(member.name)
            if name.is_absolute() or '..' in name.parts or not (member.isfile() or member.isdir() or member.issym()):
                raise Error('Unsafe backup member.')
            if not any(name == Path(p) or Path(p) in name.parents for p in
                       ('etc/vpnplus-nextgen', 'var/lib/vpnplus-nextgen', 'etc/letsencrypt', 'etc/nginx/sites-available/accountingplus',
                        'var/lib/accountingplus-android/keys')):
                raise Error('Backup contains an unexpected path.')
            if member.issym():
                target = Path(os.path.normpath(str(name.parent / member.linkname)))
                if not str(name).startswith('etc/letsencrypt/') or not str(target).startswith('etc/letsencrypt/archive/'):
                    raise Error('Unsafe backup symlink.')


def restore(config, directory):
    directory = Path(directory).resolve()
    metadata = verify_backup(directory)
    commit = metadata['installation']['commit']
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise Error('Invalid backup application commit.')
    release = ROOT / 'releases' / commit
    if not (release / '.venv/bin/python').is_file():
        raise Error('Matching application release must be retained locally before restoring this backup.')
    confirm('Restore replaces current database/configuration and activates the matching retained application. A pre-restore backup will be retained.')
    telegram = active_telegram()
    backup(config, keep_stopped=True)
    staging = 'accountingplus_restore_' + secrets.token_hex(8)
    retained = 'accountingplus_retained_' + secrets.token_hex(8)
    try:
        psql(f'CREATE DATABASE {staging} OWNER accountingplus;')
        psql(f'REVOKE ALL ON DATABASE {staging} FROM PUBLIC;')
        # Read the dump as root; feed stdin to pg_restore so no world-readable temporary copy is needed.
        run(['runuser', '-u', 'postgres', '--', 'pg_restore', '--exit-on-error', '--no-owner', '--no-acl',
             '--role=accountingplus', '-d', staging], data=(directory / 'database.dump').read_bytes())
        psql(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='accountingplus' AND pid<>pg_backend_pid();")
        psql(f'BEGIN; ALTER DATABASE accountingplus RENAME TO {retained}; '
             f'ALTER DATABASE {staging} RENAME TO accountingplus; COMMIT;')
        native_radius_role()                    # the restored database is new: FreeRADIUS needs its CONNECT grant again (schema grants come back when the API starts)
        # verify_backup already validated every path/link before any database changes.
        with tarfile.open(directory / 'configuration.tar.gz') as archive:
            archive.extractall('/', filter='fully_trusted')
        # tar does not record POSIX ACLs; a recovered token must remain readable by the existing bridge.
        run(['setfacl', '-m', 'u:freerad:--x', ETC])
        run(['setfacl', '-m', 'u:freerad:r--', ETC / 'radius.token'])
        activate(release)
        apply_nginx(nginx(metadata['installation']))
        save(metadata['installation'])
        run(['systemctl', 'start', *loaded((UNIT, RADIUS_AGENT)), 'freeradius', BACKUP_TIMER])
        wait_api()
        health(metadata['installation'])
        if telegram and int(metadata['installation']['schema']) >= 55:
            run(['systemctl', 'start', *telegram])
        print('Restore verified. Previous database retained as ' + retained)
    except Exception:
        raise Error('Restore failed. Services may be stopped; previous database retained. Follow recovery guide; no automatic destructive rollback.') from None


def change_web(config, new):
    new['host'] = host(new['host'])
    new['port'] = port(new['port'])
    if new['host'] != config['host']:
        dns_check(new)
    if new['port'] != config['port']:
        available(new['port'])
    previous = SITE.read_bytes()
    try:
        if new['ssl'] and new['host'] != config['host']:
            raise Error('For an HTTPS domain change, first obtain the new certificate with accountingplus ssl --domain NEWDOMAIN.')
        apply_nginx(nginx(new))
        health(new)
        save(new)
    except Exception:
        apply_nginx(previous.decode())
        raise


def ssl(config, domain=None):
    new = dict(config)
    if domain:
        new['host'] = host(domain)
    if not DOMAIN.fullmatch(new['host']):
        raise Error('HTTPS requires a public domain.')
    dns_check(new)
    if new['port'] == 80:
        new['port'] = port(input('HTTPS port [443]: ') or '443')
        available(new['port'])
    if new['port'] == 80:
        raise Error('HTTPS port must differ from HTTP-01 port 80.')
    new['email'] = config.get('email') or input("Email for Let's Encrypt notices (optional, Enter to skip): ").strip()
    if new['email'] and (not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', new['email']) or new['email'].startswith('-')):
        raise Error('Invalid email.')
    if new.get('backup_host') == new['host']:
        new['backup_host'] = ''
    confirm('Accept the Let’s Encrypt subscriber agreement (https://letsencrypt.org/repository/)?')
    previous = SITE.read_text()
    try:
        # Preserve the existing panel while adding the ACME challenge listener on port 80.
        plain = dict(config, ssl=False)
        challenge_config = dict(new, ssl=True)
        if config['port'] == 80 and not config['ssl']:
            challenge_text = nginx(plain).replace(f"server_name {' '.join(names(config))};", f"server_name {' '.join(dict.fromkeys(names(config) + names(new)))};")
        else:
            # Existing TLS config already has a port-80 block; temporarily use its old name plus new name there.
            challenge_text = previous if config['ssl'] else previous + nginx(challenge_config, challenge_only=True)
            if config['ssl']:
                challenge_text = challenge_text.replace(f"server_name {' '.join(names(config))};", f"server_name {' '.join(dict.fromkeys(names(config) + names(new)))};")
        apply_nginx(challenge_text)
        certificate(new)
        new['ssl'] = True
        apply_nginx(nginx(new))
        health(new)
        save(new)
    except Exception:
        apply_nginx(previous)
        raise


def upgrade(config, archive, checksum, acknowledge, interactive=False):
    if not archive or not checksum:
        raise Error('Upgrade requires --archive and independently approved --sha256.')
    if shutil.disk_usage(ROOT).free < MIN_DISK:
        raise Error('At least 4 GiB free is required before upgrade.')
    with tempfile.TemporaryDirectory(prefix='accountingplus-upgrade-') as temp:
        manifest = unpack(archive, checksum, temp)
        old_schema, new_schema = int(app((ROOT / 'current').resolve(), 'check')['schema']), int(manifest['schema'])
        if new_schema < old_schema:
            raise Error('Schema downgrade refused.')
        if new_schema != old_schema and interactive:
            say(f'This version moves the database schema {old_schema} -> {new_schema}. A verified backup is taken first; going back means restoring it.', YELLOW)
            confirm('Apply the database migration?')
            acknowledge = f'{old_schema}:{new_schema}'
        if new_schema != old_schema and acknowledge != f'{old_schema}:{new_schema}':
            raise Error(f'Migration {old_schema}:{new_schema} requires --ack-migration {old_schema}:{new_schema}. '
                        'Schema changes may be irreversible; binary rollback alone is unsafe.')
        confirm('Install the approved archive and apply its migrations?')
        recovery = backup(config)
        previous = (ROOT / 'current').resolve()
        release = install_release(temp, manifest)
        # Rehearse migrations against an isolated local database before changing the active code/database.
        rehearsal = 'accountingplus_rehearsal_' + secrets.token_hex(8)
        try:
            psql(f'CREATE DATABASE {rehearsal} OWNER accountingplus;')
            run(['runuser', '-u', 'postgres', '--', 'pg_restore', '--exit-on-error', '--no-owner', '--no-acl',
                 '--role=accountingplus', '-d', rehearsal], data=(recovery / 'database.dump').read_bytes())
            db_url = (ETC / 'database.url').read_text().strip().rsplit('/', 1)[0] + '/' + rehearsal
            program = 'import sys; from ng.db import create_schema,make_engine; create_schema(make_engine(sys.stdin.read()))'
            run(['runuser', '-u', 'accountingplus', '--', 'env', 'PYTHONPATH=' + str(release / 'backend'),
                 release / '.venv/bin/python', '-c', program], data=db_url.encode())
        finally:
            psql(f'DROP DATABASE IF EXISTS {rehearsal} WITH (FORCE);')
        if new_schema >= 55:
            if any(shutil.which(command) is None for command in ('wg', 'ip')):
                install_packages(WIREGUARD_PACKAGES)
            install_telegram_units()
            run(['systemctl', 'daemon-reload'])
        if new_schema >= 61:
            if not Path('/usr/lib/freeradius/rlm_sql_postgresql.so').exists():
                install_packages(['freeradius-postgresql'])
            native_radius_role()                       # before the migration, so it grants the entry points to the role
            write(UNIT_DIR / (RADIUS_AGENT + '.service'), radius_agent_unit(), 0o644)
            run(['systemctl', 'daemon-reload'])
            run(['systemctl', 'enable', RADIUS_AGENT])
        telegram = active_telegram()
        # The rehearsal may take time while users keep working. Snapshot again at cutover.
        recovery = backup(config, keep_stopped=True)
        try:
            if int(app(release, 'migrate')['schema']) != new_schema:
                raise Error('Migrated database schema differs from the release manifest.')
            activate(release)
            if new_schema >= 61:
                current = Path('/etc/freeradius/3.0/sites-enabled/ng')
                native_radius_files(release, loopback=not current.exists() or 'ipaddr = 127.0.0.1' in current.read_text())   # keep the listeners the Owner chose
                run(['freeradius', '-XC'])
            run(['systemctl', 'start', *loaded((UNIT, RADIUS_AGENT)), 'freeradius', BACKUP_TIMER])
            wait_api()
            apply_nginx(nginx(config))                 # the new panel's script hash and any new location
            health(config)
            config.update(previous_commit=previous.name, commit=manifest['application_commit'], schema=manifest['schema'], version=manifest.get('version'))
            save(config)
            # Copy the approved management code only after the application upgrade is healthy.
            for name in ('accountingplus.py', 'application.py'):
                write(Path('/usr/local/lib/accountingplus') / name,
                      (release / 'deploy/installer' / name).read_bytes(), 0o644)
            write('/usr/local/bin/vip', VIP_WRAPPER, 0o755)
            install_domain_agent()
            if telegram:
                run(['systemctl', 'start', *telegram])
            print('Upgrade verified; recovery backup: ' + str(recovery))
        except Exception:
            # Stop potentially unhealthy new code. Do not restart older code on a migrated schema automatically.
            run(['systemctl', 'stop', *telegram, *loaded(WRITERS)])
            raise Error(f'Upgrade failed; services stopped, data preserved. Backup {recovery}; previous code {previous}. '
                        'Use the documented explicit database recovery procedure.') from None


def status(config):
    print(f"Panel URL: {url(config)}\nInstalled version: {config['commit']}\nState: {config.get('status', 'unknown')}")
    for name in (*SERVICES, 'postgresql'):
        result = subprocess.run(['systemctl', 'is-active', name], capture_output=True)
        print(name + ': ' + result.stdout.decode().strip())


def recover(config, defer_ssl=False):
    if config.get('status') != 'incomplete' or config.get('stage') != 'owner':
        raise Error('Automatic recovery is available only after Owner creation. Earlier failures require the recovery guide; no data will be reset.')
    if defer_ssl:
        config['ssl'] = False
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', *SERVICES])
    wait_api()
    if config['ssl']:
        apply_nginx(nginx(config, challenge_only=True))
        certificate(config)
    apply_nginx(nginx(config))
    print('Verify the existing Administrator password to finish the interrupted installation.')
    counts = health(config, password())
    config.update(status='ready', schema=counts['schema'])
    save(config)
    print('Installation recovery verified: ' + url(config))


VIP_WRAPPER = '#!/bin/sh\nexec /usr/bin/python3 /usr/local/lib/accountingplus/accountingplus.py menu "$@"\n'


def print_row(label, value, color=MAGENTA):
    print(f'  {GREEN}{label:<16}{RESET}: {color}{value}{RESET}')


def github(path, accept='application/vnd.github+json', timeout=20):
    repository = (load().get('repository') if (META / 'installation.json').exists() else None) or GITHUB_REPO
    req = urllib.request.Request(f'https://api.github.com/repos/{repository}{path}', headers={'User-Agent': 'AccountingPlus-vip', 'Accept': accept})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as answer:
            return json.loads(answer.read(4 * 1024**2))
    except (OSError, ValueError):
        raise Error(f'GitHub ({repository}) could not be reached or has no public releases; check the server\'s Internet access.') from None


def releases():
    return [item for item in github('/releases?per_page=30') if not item.get('draft')]


def release_for(tag=None):
    found = releases()
    chosen = next((item for item in found if item['tag_name'] == tag), None) if tag else (found[0] if found else None)
    if chosen is None:
        raise Error(f'Release {tag or "(latest)"} not found on GitHub.')
    return chosen


def download_release(item, folder):
    """The installer archive of a GitHub release, checked against GitHub's own SHA-256 of the asset and the release's SHA256SUMS."""
    asset = next((a for a in item['assets'] if re.fullmatch(r'accountingplus-[0-9a-f]{12}-installer-[0-9a-f]{12}-rc\.tar\.gz', a['name'])), None)
    sums = next((a for a in item['assets'] if a['name'] == 'SHA256SUMS'), None)
    if asset is None or sums is None:
        raise Error('The release has no installer archive or SHA256SUMS.')
    expected = (asset.get('digest') or '').removeprefix('sha256:')
    listed = dict(reversed(line.split()) for line in request(sums['browser_download_url']).decode().splitlines() if line.strip())
    if not re.fullmatch('[0-9a-f]{64}', expected) or listed.get(asset['name']) != expected:
        raise Error('The release checksums disagree; nothing was installed.')
    target = Path(folder) / asset['name']
    with urllib.request.urlopen(urllib.request.Request(asset['browser_download_url'], headers={'User-Agent': 'AccountingPlus-vip'}), timeout=120) as answer, target.open('wb') as out:
        shutil.copyfileobj(answer, out)
    if digest(target) != expected:
        raise Error('Downloaded archive checksum mismatch; nothing was installed.')
    return target, expected


def update_to(config, tag=None):
    item = release_for(tag)
    if item['tag_name'] == config.get('version') and not tag:
        say(f"Already on the latest release {item['tag_name']}.")
        return
    say(f"Release {item['tag_name']}{' (pre-release)' if item.get('prerelease') else ''} published {item.get('published_at', '')[:10]}", CYAN)
    with tempfile.TemporaryDirectory(prefix='accountingplus-download-') as folder:
        archive, checksum = download_release(item, folder)
        upgrade(config, archive, checksum, None, interactive=True)


def check_updates(config):
    found = releases()
    print_row('Installed', config.get('version') or config['commit'][:12])
    print_row('Latest', found[0]['tag_name'] if found else '-')
    for item in found[:10]:
        print(f"  {item['tag_name']:<16} {item.get('published_at', '')[:10]}  {'pre-release' if item.get('prerelease') else 'stable'}")


def cert_dates(config):
    path = Path('/etc/letsencrypt/live') / config['host'] / 'fullchain.pem'
    if not config.get('ssl') or not path.exists():
        return None
    text = run(['openssl', 'x509', '-noout', '-startdate', '-enddate', '-ext', 'subjectAltName', '-in', path]).decode()
    when = lambda key: dt.datetime.strptime(re.search(key + r'=(.+)', text).group(1).strip(), '%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc)
    end = when('notAfter')
    return {'issued': when('notBefore'), 'expires': end, 'days': (end - dt.datetime.now(dt.timezone.utc)).days,
            'names': re.findall(r'DNS:([^,\s]+)', text)}


def renewal_enabled():
    return subprocess.run(['systemctl', 'is-enabled', '--quiet', 'certbot.timer'], capture_output=True).returncode == 0


def ssl_status(config):
    found = cert_dates(config)
    if found is None:
        say('SSL is not enabled.', YELLOW)
        return
    print_row('Domains', ', '.join(found['names']))
    print_row('Issued', found['issued'].strftime('%Y-%m-%d'))
    print_row('Expires', found['expires'].strftime('%Y-%m-%d') + f" ({found['days']} days left)", GREEN if found['days'] > 14 else RED)
    print_row('Auto renewal', 'Enabled (certbot.timer, twice a day)' if renewal_enabled() else 'Disabled', GREEN if renewal_enabled() else RED)
    last = Path('/var/log/letsencrypt/letsencrypt.log')
    if last.exists():
        tail = [line for line in last.read_text(errors='replace').splitlines() if 'renew' in line.lower()][-3:]
        for line in tail:
            print('  ' + line[:150])


def set_renewal(enabled):
    run(['systemctl', 'enable' if enabled else 'disable', '--now', 'certbot.timer'])
    say('Automatic SSL renewal ' + ('enabled.' if enabled else 'disabled: renew by hand before the certificate expires.'), GREEN if enabled else YELLOW)


def set_backup_domain(config, value):
    value = host(value) if value else ''
    new = dict(config, backup_host=value)
    if value and (not config.get('ssl') or not DOMAIN.fullmatch(value)):
        raise Error('A backup domain needs SSL on the primary domain and must be a domain name.')
    if value:
        dns_check(new)
    previous = SITE.read_text()
    try:
        if value:
            certificate(new)              # the port-80 server answers the challenge for any name that reaches this host
        apply_nginx(nginx(new))
        health(new)
        save(new)
        say('Backup domain ' + (f'set: {url(dict(new, host=value))}' if value else 'removed.'))
    except Exception:
        apply_nginx(previous)
        raise


def change_primary(config):
    value = host(input('New primary domain: '))
    keep = config['ssl'] and ask(f"Keep {config['host']} as the backup domain? [Y/n]:", 'y').lower() == 'y'
    if config['ssl']:
        ssl(dict(config, backup_host=config['host'] if keep else config.get('backup_host', '')), value)
    else:
        change_web(config, dict(config, host=value))
    say('Primary domain changed. Bots: update each bot\'s public address in the panel (Telegram bots) if it used the old name.', YELLOW)


def backups():
    folder = META / 'backups'
    return sorted((p for p in folder.iterdir() if (p / 'backup.json').exists()), reverse=True) if folder.exists() else []


def list_backups():
    found = backups()
    for index, path in enumerate(found, 1):
        size = sum(f.stat().st_size for f in path.iterdir()) // 1024**2
        meta = json.loads((path / 'backup.json').read_text())['installation']
        print(f"  {index:>2}) {path.name}  {size} MiB  version {meta.get('version') or meta.get('commit', '')[:12]}  schema {meta.get('schema', '-')}")
    if not found:
        say('No installer backups yet (vip > Create Backup).', YELLOW)
    return found


def restore_menu(config):
    found = list_backups()
    if found:
        choice = ask('Backup number to restore (Enter to cancel):')
        if choice.isdecimal() and 1 <= int(choice) <= len(found):
            restore(config, found[int(choice) - 1])


def unit_list():
    return [(label, name) for label, name in (('API (backend + web panel)', UNIT), ('RADIUS agent', RADIUS_AGENT), ('FreeRADIUS', 'freeradius'),
            ('Nginx', 'nginx'), ('PostgreSQL', 'postgresql'), ('Backup timer', BACKUP_TIMER), ('Telegram worker', TELEGRAM),
            ('Telegram VPN helper', TELEGRAM_VPN)) if loaded((name,))]


def service_state(name):
    return subprocess.run(['systemctl', 'is-active', name], capture_output=True).stdout.decode().strip() or 'unknown'


def services_menu(units):
    for index, (label, name) in enumerate(units, 1):
        state = service_state(name)
        print(f"  {index}) {label:<28} {GREEN if state == 'active' else RED}{state}{RESET}")
    choice = ask('Service number (Enter to cancel):')
    if not (choice.isdecimal() and 1 <= int(choice) <= len(units)):
        return
    label, name = units[int(choice) - 1]
    action = ask('start, stop, restart, status or logs:').lower()
    if action not in {'start', 'stop', 'restart', 'status', 'logs'}:
        return
    if action == 'logs':
        subprocess.run(['journalctl', '-u', name, '-n', '80', '--no-pager'], check=False)
    elif action == 'status':
        subprocess.run(['systemctl', 'status', name, '--no-pager', '-n', '5'], check=False)
    else:
        if action in {'stop', 'restart'} and name in {'postgresql', UNIT, 'freeradius'}:
            confirm(f'{action.title()} {label}? Customers cannot sign in while it is down.')
        run(['systemctl', action, name])
        say(f'{label}: {service_state(name)}')


def system_info():
    info = platform.freedesktop_os_release()
    memory = dict(re.findall(r'(\w+):\s+(\d+)', Path('/proc/meminfo').read_text()))
    total, avail = int(memory['MemTotal']) // 1024, int(memory['MemAvailable']) // 1024
    disk = shutil.disk_usage('/')
    print_row('OS', f"{info.get('PRETTY_NAME')} ({platform.machine()})")
    print_row('CPU', f"{os.cpu_count()} cores, load {' '.join(Path('/proc/loadavg').read_text().split()[:3])}")
    print_row('RAM', f'{total - avail} / {total} MiB used')
    print_row('Disk', f'{(disk.used) // 1024**3} / {disk.total // 1024**3} GiB used')
    print_row('Uptime', f"{int(float(Path('/proc/uptime').read_text().split()[0]) // 3600)} hours")


def repair(config):
    run(['systemctl', 'daemon-reload'])
    run(['freeradius', '-XC'])
    apply_nginx(nginx(config))
    run(['systemctl', 'restart', *loaded((UNIT, RADIUS_AGENT)), 'freeradius'])
    run(['systemctl', 'start', BACKUP_TIMER])
    wait_api()
    health(config)
    say('Installation repaired: configuration checked, services restarted, health checks PASS.')


def uninstall(config):
    say('Uninstall removes the AccountingPlus program, its services and its web site. The database and backups are kept unless you delete them in the next step.', YELLOW)
    confirm('Uninstall AccountingPlus?')
    if ask('Create a verified backup first? [Y/n]:', 'y').lower() == 'y':
        backup(config)
    units = [name for _label, name in unit_list() if name not in {'nginx', 'postgresql', 'freeradius'}] + [BACKUP_SERVICE]
    run(['systemctl', 'disable', '--now', *loaded(units)])
    for name in units:
        (UNIT_DIR / (name if '.' in name else name + '.service')).unlink(missing_ok=True)
    LINK.unlink(missing_ok=True)
    SITE.unlink(missing_ok=True)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'reload-or-restart', 'nginx'])
    shutil.rmtree(ROOT, ignore_errors=True)
    if input(RED + 'Also DELETE the database, its secrets and every backup? This cannot be undone. Type DELETE to confirm: ' + RESET).strip() == 'DELETE':
        psql('DROP DATABASE IF EXISTS accountingplus WITH (FORCE);')
        for path in (ETC, STATE, META):
            shutil.rmtree(path, ignore_errors=True)
        say('Database and backups deleted.', YELLOW)
    else:
        say(f'Database kept; backups kept in {META}/backups.', GREEN)
    for path in ('/usr/local/bin/vip', '/usr/local/bin/accountingplus'):
        Path(path).unlink(missing_ok=True)
    shutil.rmtree('/usr/local/lib/accountingplus', ignore_errors=True)
    say('AccountingPlus uninstalled. Packages (PostgreSQL, FreeRADIUS, Nginx) stay installed.')


def header(config):
    try:
        latest = releases()[0]['tag_name']
    except (Error, IndexError, KeyError):
        latest = 'unavailable'
    info = platform.freedesktop_os_release()
    addresses = local_addresses()
    v6 = next((a for a in addresses if ':' in a and not a.startswith('fe80')), '-')
    try:
        found = cert_dates(config)
    except Error:
        found = None
    states = {name: service_state(name) for _label, name in unit_list()}
    optional = {name for name in TELEGRAM_SERVICES if subprocess.run(['systemctl', 'is-enabled', '--quiet', name], capture_output=True).returncode}
    running = all(state == 'active' for name, state in states.items() if name not in optional)       # Telegram workers run only after a bot is set up
    print(CYAN + '╔' + '═' * 46 + '╗\n║' + f'{BOLD}{MAGENTA}AccountingPlus — VIPServer Team{RESET}{CYAN}'.center(46 + len(BOLD + MAGENTA + RESET + CYAN)) + '║\n╚' + '═' * 46 + '╝' + RESET)
    say('\n───── Server Information ─────────────────────', YELLOW)
    for label, value in (('OS', f"{info.get('PRETTY_NAME')} ({platform.machine()})"), ('IPv4', server_ipv4() or '-'), ('IPv6', v6),
                         ('Primary Domain', config['host']), ('Backup Domain', config.get('backup_host') or '-'),
                         ('Reserved Domain', (config.get('reserved_host') + ' (not active)') if config.get('reserved_host') else '-'), ('Panel URL', url(config)),
                         ('Admin Username', config.get('owner', '-')), ('Version', config.get('version') or '-'), ('Latest on GitHub', latest),
                         ('Schema', config.get('schema', '-')), ('Commit', config.get('commit', '')[:12]),
                         ('SSL Status', f"Active, {found['days']} days left" if found else 'Not enabled'),
                         ('Services', 'Running' if running else 'Attention: ' + ', '.join(n for n, st in states.items() if st != 'active' and n not in optional))):
        print_row(label, value, (RED if label == 'Services' and not running else MAGENTA))
    states = {name: state for name, state in states.items() if name not in optional}
    memory = dict(re.findall(r'(\w+):\s+(\d+)', Path('/proc/meminfo').read_text()))
    disk = shutil.disk_usage('/')
    print_row('CPU / RAM / Disk', f"load {Path('/proc/loadavg').read_text().split()[0]} / "
              f"{(int(memory['MemTotal']) - int(memory['MemAvailable'])) * 100 // int(memory['MemTotal'])}% / {disk.used * 100 // disk.total}%")


def set_reserved(config, value):
    """Only recorded: a reserved domain needs no DNS record and no certificate until it is activated."""
    value = host(value) if value else ''
    if value and (not DOMAIN.fullmatch(value) or value in names(config)):
        raise Error('Enter a domain name that is not already the primary or the active backup domain.')
    save(dict(config, reserved_host=value))
    say(f'Reserved domain {"recorded: " + value if value else "removed"}. The app learns it at its next refresh; it is tried only when every other address fails.')


def activate_reserved(config):
    value = config.get('reserved_host')
    if not value:
        raise Error('No reserved domain is recorded (vip > Set Reserved Domain).')
    say(f'Activating {value}: its A record must point to this server now.', YELLOW)
    set_backup_domain(config, value)                   # DNS check, one certificate for every name, nginx, health


def promote_reserved(config):
    value = config.get('reserved_host') or config.get('backup_host')
    if not value or not config.get('ssl'):
        raise Error('Promotion needs SSL and a reserved or backup domain.')
    keep = ask(f"Keep {config['host']} as the backup domain? [y/N]:").lower() == 'y'
    ssl(dict(config, backup_host=config['host'] if keep else '', reserved_host=''), value)
    say(f'{value} is now the primary domain. Record a new reserved domain with vip > Set Reserved Domain.', YELLOW)


def builder_units():
    python = ROOT / 'current/.venv/bin/python'
    service = f"""[Unit]
Description=AccountingPlus Android App Builder (one queued build)
[Service]
Type=oneshot
User=apbuilder
Group=apbuild
UMask=0007
Nice=19
CPUWeight=5
CPUQuota=150%
MemoryMax=4G
IOSchedulingClass=idle
TimeoutStartSec=4000
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={ANDROID} {STATE}/app-builder
ExecStart={python} {ROOT}/current/backend/ng/clientapi/app_builder_worker.py
"""
    path = f"""[Unit]
Description=AccountingPlus Android App Builder queue
[Path]
PathExistsGlob={STATE}/app-builder/queue/*.json
[Install]
WantedBy=paths.target
"""
    return {BUILDER + '.service': service, BUILDER + '.path': path}


def release_asset(item, name, folder, expected=None):
    asset = next((a for a in item['assets'] if a['name'] == name), None)
    if asset is None:
        raise Error(f'The release has no {name}.')
    target = Path(folder) / name
    with urllib.request.urlopen(urllib.request.Request(asset['browser_download_url'], headers={'User-Agent': 'AccountingPlus-vip'}), timeout=600) as answer, target.open('wb') as out:
        shutil.copyfileobj(answer, out)
    got = digest(target)
    if (asset.get('digest') and asset['digest'] != 'sha256:' + got) or (expected and expected != got):
        raise Error(f'{name}: checksum mismatch; nothing was installed.')
    return target


def keytool(args, secret):
    """keytool with the password in a private file, never on the command line or in a prompt."""
    with tempfile.TemporaryDirectory() as folder:
        pw = Path(folder) / 'pw'
        write(pw, secret, 0o600)
        return run(['keytool', *args, '-storepass:file', pw, *(['-keypass:file', pw] if '-genkeypair' in args else [])]).decode()


def signer_fingerprint():
    props = dict(line.split('=', 1) for line in (ANDROID / 'keys/signing.properties').read_text().splitlines() if '=' in line)
    text = keytool(['-list', '-v', '-keystore', props['storeFile'], '-storetype', 'PKCS12', '-alias', props['keyAlias']], props['storePassword'])
    return re.search(r'SHA256:\s*([0-9A-F:]+)', text).group(1)


def install_builder(config):
    say('The Android App Builder needs about 3 GB of disk and builds with a 4 GB memory ceiling at the lowest priority.', YELLOW)
    confirm('Install the Android App Builder (OpenJDK from Ubuntu, the Android source kit and offline toolchain from GitHub)?')
    install_packages(['openjdk-21-jdk-headless', 'openjdk-17-jdk-headless', 'unzip'])          # 21 runs Gradle, 17 is the toolchain some modules ask for
    subprocess.run(['groupadd', '-f', 'apbuild'], check=False)
    if subprocess.run(['id', '-u', 'apbuilder'], capture_output=True).returncode:
        run(['useradd', '--system', '--home-dir', ANDROID, '--shell', '/usr/sbin/nologin', '--gid', 'apbuild', 'apbuilder'])
    run(['usermod', '-aG', 'apbuild', 'accountingplus'])
    for path in (ANDROID, ANDROID / 'keys', ANDROID / 'work'):
        path.mkdir(mode=0o750, parents=True, exist_ok=True)
    (ANDROID / 'keys').chmod(0o700)
    spool = STATE / 'app-builder'
    for path in (spool, spool / 'queue', spool / 'builds'):
        path.mkdir(exist_ok=True)
        run(['chown', 'accountingplus:apbuild', path])
        path.chmod(0o2770)
    run(['chgrp', 'apbuild', STATE])
    STATE.chmod(0o710)                                         # the worker may pass through to its spool; every other folder inside stays private
    item = release_for(ANDROID_TAG)
    with tempfile.TemporaryDirectory(prefix='accountingplus-android-', dir='/var/tmp') as folder:
        sums = release_asset(item, 'SHA256SUMS', folder)
        listed = dict(reversed(line.split()) for line in sums.read_text().splitlines() if line.strip())
        kit_name = next(name for name in listed if name.startswith('accountingplus-android-kit-'))
        tool_name = f'accountingplus-android-toolchain-{ANDROID_TAG}.tar.gz'
        say('Downloading the Android source kit and the offline toolchain (about 1.5 GB)...', CYAN)
        kit = release_asset(item, kit_name, folder, listed[kit_name])
        tool_sum = release_asset(item, tool_name + '.sha256', folder).read_text().split()[0]
        tools = release_asset(item, tool_name, folder, tool_sum)
        for name, source in (('kit', kit), ('toolchain', tools)):
            target = ANDROID / name
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir()
            with tarfile.open(source) as archive:
                archive.extractall(target, filter='data')
        for name in ('sdk', 'gradle-home'):
            shutil.rmtree(ANDROID / name, ignore_errors=True)
            os.replace(ANDROID / 'toolchain' / name, ANDROID / name)
        shutil.rmtree(ANDROID / 'toolchain', ignore_errors=True)
    keys = ANDROID / 'keys'
    if not (keys / 'release.p12').exists():
        secret = secrets.token_urlsafe(24)
        keytool(['-genkeypair', '-keystore', str(keys / 'release.p12'), '-storetype', 'PKCS12', '-alias', 'app', '-keyalg', 'RSA', '-keysize', '3072',
                 '-validity', '36500', '-dname', 'CN=AccountingPlus app, O=' + (config['host'] if DOMAIN.fullmatch(config['host']) else 'AccountingPlus')], secret)
        write(keys / 'signing.properties', f'storeFile={keys / "release.p12"}\nstorePassword={secret}\nkeyAlias=app\nkeyPassword={secret}\n', 0o600)
        (keys / 'release.p12').chmod(0o600)
        say('A new permanent signing key was created for this installation. Back it up now: vip > Export Android Signing Key.', YELLOW)
    run(['chown', '-R', 'apbuilder:apbuild', ANDROID])
    keys.chmod(0o700)
    for name, content in builder_units().items():
        write(UNIT_DIR / name, content, 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', BUILDER + '.path'])
    kit_info = json.loads((ANDROID / 'kit/KIT.json').read_text())
    write(ANDROID / 'READY.json', json.dumps({'kit': kit_info.get('version_name'), 'kit_commit': kit_info.get('commit'), 'toolchain': ANDROID_TAG,
                                             'signer_sha256': signer_fingerprint(), 'installed_at': dt.datetime.now(dt.timezone.utc).isoformat()}) + '\n', 0o644)
    run(['systemctl', 'restart', UNIT])                       # the API joins the builder group
    wait_api()
    say('Android App Builder installed: panel > Settings > Android App Builder.')


def export_signing_key():
    keys = ANDROID / 'keys'
    if not (keys / 'release.p12').exists():
        raise Error('No signing key yet (install the Android App Builder first).')
    target = Path('/root') / ('accountingplus-android-signing-' + dt.datetime.now().strftime('%Y%m%d-%H%M%S') + '.tar')
    with tarfile.open(target, 'w') as archive:
        for name in ('release.p12', 'signing.properties'):
            archive.add(keys / name, arcname=name)
    target.chmod(0o600)
    say(f'Signing key exported to {target} (root only). Keep a copy off this server: without this key no later app can update the installed one.', YELLOW)


def import_signing_key():
    path = Path(ask('Path of the keystore to import (PKCS12 .p12 or a file made by Export Android Signing Key):'))
    keys = ANDROID / 'keys'
    if not keys.is_dir():
        raise Error('Install the Android App Builder first.')
    if path.suffix == '.tar':
        with tarfile.open(path) as archive, tempfile.TemporaryDirectory() as folder:
            archive.extractall(folder, members=[m for m in archive.getmembers() if m.name in {'release.p12', 'signing.properties'} and m.isfile()], filter='data')
            props = dict(line.split('=', 1) for line in Path(folder, 'signing.properties').read_text().splitlines() if '=' in line)
            store, alias, secret = Path(folder, 'release.p12').read_bytes(), props['keyAlias'], props['storePassword']
    else:
        store, alias, secret = path.read_bytes(), ask('Key alias:'), getpass.getpass('Keystore password: ')
    probe = Path(tempfile.mkdtemp()) / 'probe.p12'
    probe.write_bytes(store)
    try:
        keytool(['-list', '-keystore', str(probe), '-storetype', 'PKCS12', '-alias', alias], secret)
    finally:
        shutil.rmtree(probe.parent, ignore_errors=True)
    confirm('Replace this installation\'s signing key? Apps signed with the old key can no longer be updated by new builds.')
    for name in ('release.p12', 'signing.properties'):
        if (keys / name).exists():
            os.replace(keys / name, keys / (name + '.previous'))
    write(keys / 'release.p12', store, 0o600)
    write(keys / 'signing.properties', f'storeFile={keys / "release.p12"}\nstorePassword={secret}\nkeyAlias={alias}\nkeyPassword={secret}\n', 0o600)
    run(['chown', '-R', 'apbuilder:apbuild', keys])
    ready = json.loads((ANDROID / 'READY.json').read_text())
    write(ANDROID / 'READY.json', json.dumps(dict(ready, signer_sha256=signer_fingerprint())) + '\n', 0o644)
    say('Signing key imported.')


DOMAIN_OPS = STATE / 'domain-ops'
DOMAIN_AGENT = 'accountingplus-domain-agent'
PANEL_ACTIONS = {'status', 'set_reserved', 'activate_reserved', 'promote_reserved', 'set_backup', 'renew', 'autorenew_on', 'autorenew_off'}


def promote_to(config, value, keep_old):
    """Non-interactive promotion (the panel's request): the new name must already resolve here; one certificate for every name."""
    new = dict(config, host=value, backup_host=config['host'] if keep_old else '', reserved_host='' if value == config.get('reserved_host') else config.get('reserved_host', ''))
    if new['backup_host'] == value:
        new['backup_host'] = ''
    dns_check(new)
    previous = SITE.read_text()
    try:
        certificate(new)
        apply_nginx(nginx(new))
        health(new)
        save(new)
    except Exception:
        apply_nginx(previous)
        raise


def domain_status(config):
    try:
        found = cert_dates(config)
    except Error:
        found = None
    last = ''
    log_file = Path('/var/log/letsencrypt/letsencrypt.log')
    if log_file.exists():
        lines = [line for line in log_file.read_text(errors='replace').splitlines() if re.search(r'renew|Congratulations|error', line, re.I)]
        last = lines[-1][:300] if lines else ''
    return {'primary': config['host'], 'backup': config.get('backup_host') or '', 'reserved': config.get('reserved_host') or '', 'ssl': bool(config.get('ssl')),
            'issued': found['issued'].isoformat() if found else None, 'expires': found['expires'].isoformat() if found else None,
            'days_left': found['days'] if found else None, 'names': found['names'] if found else [], 'auto_renewal': renewal_enabled(),
            'last_renewal_log': last, 'checked_at': dt.datetime.now(dt.timezone.utc).isoformat()}


def domain_agent():
    """Root side of the panel's Domain & SSL page. The API (user accountingplus) can only write one small request file; this agent accepts it
    only from that user, only for the fixed list of actions above, validates the value again, and does the work with the same code as vip."""
    request = DOMAIN_OPS / 'request.json'
    result = {'ok': True, 'error': ''}
    if request.exists():
        info = request.stat()
        owner = subprocess.run(['id', '-u', 'accountingplus'], capture_output=True, text=True).stdout.strip()
        try:
            if request.is_symlink() or str(info.st_uid) != owner or info.st_size > 4096:
                raise Error('refused_request')
            job = json.loads(request.read_text())
            request.unlink()
            action, value = job.get('action'), (job.get('value') or '').strip().lower()
            result['id'], result['action'] = str(job.get('id', ''))[:40], action
            if action not in PANEL_ACTIONS:
                raise Error('unknown_action')
            config = load()
            if action == 'set_reserved':
                set_reserved(config, value)
            elif action == 'activate_reserved':
                activate_reserved(config)
            elif action == 'promote_reserved':
                target = config.get('reserved_host') or config.get('backup_host')
                if not target or not config.get('ssl'):
                    raise Error('Promotion needs SSL and a reserved or backup domain.')
                promote_to(config, target, bool(job.get('keep_old')))
            elif action == 'set_backup':
                set_backup_domain(config, value)
            elif action == 'renew':
                if not config.get('ssl'):
                    raise Error('SSL is not enabled.')
                run(['certbot', 'renew', '--cert-name', config['host']], timeout=900)          # certbot itself skips a certificate that is not yet due
            elif action in {'autorenew_on', 'autorenew_off'}:
                set_renewal(action == 'autorenew_on')
        except (Error, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
            result.update(ok=False, error=str(exc) if isinstance(exc, Error) else type(exc).__name__)
            request.unlink(missing_ok=True)
        result['at'] = dt.datetime.now(dt.timezone.utc).isoformat()
        write(DOMAIN_OPS / 'result.json', json.dumps(result) + '\n', 0o644)
    write(DOMAIN_OPS / 'status.json', json.dumps(domain_status(load())) + '\n', 0o644)


def domain_agent_units():
    script = '/usr/local/lib/accountingplus/accountingplus.py'
    service = f"""[Unit]
Description=AccountingPlus Domain & SSL agent (requests from the panel)
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {script} domain-agent
"""
    path = f"""[Unit]
Description=AccountingPlus Domain & SSL request
[Path]
PathExists={DOMAIN_OPS}/request.json
[Install]
WantedBy=paths.target
"""
    timer = """[Unit]
Description=AccountingPlus Domain & SSL status refresh
[Timer]
OnBootSec=2min
OnUnitActiveSec=6h
[Install]
WantedBy=timers.target
"""
    return {DOMAIN_AGENT + '.service': service, DOMAIN_AGENT + '.path': path, DOMAIN_AGENT + '.timer': timer}


def install_domain_agent():
    DOMAIN_OPS.mkdir(exist_ok=True)
    run(['chown', 'accountingplus:accountingplus', DOMAIN_OPS])
    DOMAIN_OPS.chmod(0o755)
    for name, content in domain_agent_units().items():
        write(UNIT_DIR / name, content, 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', DOMAIN_AGENT + '.path', DOMAIN_AGENT + '.timer'])


MENU = (
    ('Panel Management', (('1', 'Update AccountingPlus'), ('2', 'Install Specific Version'), ('3', 'Check for Updates'),
                          ('4', 'Start Services'), ('5', 'Stop Services'), ('6', 'Restart Services'), ('7', 'Check Service Status'),
                          ('8', 'Reset Administrator Password'))),
    ('Domain & SSL Management', (('9', 'Change Primary Domain'), ('10', 'Set / Remove Backup Domain'), ('11', 'Install SSL Certificate'),
                                 ('12', 'Renew SSL Certificate'), ('13', 'Check SSL Status'), ('14', 'Enable SSL Auto Renewal'),
                                 ('15', 'Disable SSL Auto Renewal'))),
    ('Reserved Domain (for the app when the primary is blocked)', (('21', 'Set Reserved Domain (no DNS needed)'), ('22', 'Activate Reserved Domain (DNS + SSL)'),
                                                                   ('23', 'Promote Reserved Domain to Primary'))),
    ('Backup & Restore', (('16', 'Create Backup'), ('17', 'Restore Backup / Roll Back Version'), ('18', 'List Backups'))),
    ('Android App Builder', (('24', 'Install / Update Android App Builder'), ('25', 'Export Android Signing Key'), ('26', 'Import Android Signing Key'))),
    ('Service Management', (('20', 'Manage One Service (start/stop/restart/logs)'),)),
    ('System Utilities', (('27', 'View System Information'), ('28', 'View API Logs'), ('29', 'Run Health Check'),
                          ('30', 'Change Web Port'), ('32', 'Repair Installation'), ('33', 'Uninstall AccountingPlus'))),
)


def menu():
    while True:
        config = load()
        print('\033[2J\033[H' if _TTY else '', end='')
        header(config)
        for title, items in MENU:
            say(f'\n───── {title} ' + '─' * max(4, 40 - len(title)), YELLOW)
            for left, right in zip(items[::2], items[1::2] + ((None, None),) if len(items) % 2 else items[1::2]):
                cell = lambda item: (f'{RED if item[1].startswith("Uninstall") else GREEN}{item[0]:>3}) {item[1]:<38}{RESET}' if item and item[0] else '')
                print('  ' + cell(left) + cell(right))
        say('\n    0) Exit', RED)
        choice = ask('\nSelect Operation :')
        if choice in {'0', 'q', 'exit', ''}:
            return
        actions = {
            '1': lambda: update_to(config), '2': lambda: update_to(config, ask('Version tag (for example v1.1.0-rc.1):')),
            '3': lambda: check_updates(config), '4': lambda: manage_command(config, 'start'), '5': lambda: manage_command(config, 'stop'),
            '6': lambda: manage_command(config, 'restart'), '7': lambda: status(config), '8': lambda: manage_command(config, 'password'),
            '9': lambda: change_primary(config), '10': lambda: set_backup_domain(config, ask('Backup domain (Enter to remove it):')),
            '11': lambda: ssl(config, None if DOMAIN.fullmatch(config['host']) else ask('Domain for the panel:')), '12': lambda: manage_command(config, 'renew'), '13': lambda: ssl_status(config),
            '14': lambda: set_renewal(True), '15': lambda: set_renewal(False), '16': lambda: backup(config), '17': lambda: restore_menu(config),
            '18': list_backups, '20': lambda: services_menu(unit_list()), '27': system_info,
            '21': lambda: set_reserved(config, ask('Reserved domain (Enter to remove it):')), '22': lambda: activate_reserved(config),
            '23': lambda: promote_reserved(config), '24': lambda: install_builder(config), '25': export_signing_key, '26': import_signing_key,
            '28': lambda: subprocess.run(['journalctl', '-u', UNIT, '-n', '80', '--no-pager'], check=False),
            '29': lambda: say(json.dumps(health(config), indent=2)), '30': lambda: change_web(config, dict(config, port=input('New public web port: '))),
            '32': lambda: repair(config), '33': lambda: uninstall(config),
        }
        if choice not in actions:
            continue
        try:
            actions[choice]()
            say('\nDone.', GREEN)
        except (Error, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
            say('\nFailed: ' + (str(exc) if isinstance(exc, Error) else type(exc).__name__ + ': operation failed; nothing else was changed.'), RED)
        except KeyboardInterrupt:
            say('\nCancelled.', YELLOW)
        if choice == '33' and not (META / 'installation.json').exists():
            return
        input(CYAN + '\nPress Enter to return to the menu...' + RESET)


def manage_command(config, command):
    manage(argparse.Namespace(command=command, archive=None, sha256=None, ack_migration=None, domain=None, source=None, defer_ssl=False))


def manage(args):
    config = load()
    action = args.command
    if action == 'menu':
        return menu()
    if action == 'status':
        status(config)
    elif action == 'url':
        print(url(config))
    elif action == 'version':
        print(config['commit'])
    elif action in {'start', 'stop', 'restart'}:
        if action in {'stop', 'restart'}:
            run(['systemctl', 'stop', BACKUP_SERVICE])
        run(['systemctl', action, *SERVICES])
        if action != 'stop':
            wait_api()
            health(config)
    elif action == 'health':
        print(json.dumps(health(config), indent=2))
    elif action == 'logs':
        # Journald may include user-controlled input; only root can request/display it.
        subprocess.run(['journalctl', '-u', UNIT, '-n', '60', '--no-pager'], check=False)
    elif action == 'domain':
        change_web(config, dict(config, host=input('New domain/IP: ')))
    elif action == 'port':
        change_web(config, dict(config, port=input('New public web port: ')))
    elif action == 'ssl':
        ssl(config, args.domain)
    elif action == 'renew':
        if not config['ssl']:
            raise Error('SSL is not enabled.')
        run(['certbot', 'renew', '--cert-name', config['host'], '--dry-run', '--run-deploy-hooks'])
        run(['certbot', 'renew', '--cert-name', config['host']])
        health(config)
    elif action == 'password':
        value = password()
        reset = app((ROOT / 'current').resolve(), 'reset-password', {'password': value})
        health(dict(config, owner=reset['owner_username']), value)
        print('Administrator password changed; previous Administrator sessions revoked.')
    elif action == 'backup':
        backup(config)
    elif action == 'restore':
        restore(config, input('Absolute verified backup directory: ').strip())
    elif action == 'upgrade':
        archive = args.archive or input('Approved release archive path: ').strip()
        checksum = args.sha256 or input('Independently approved SHA-256: ').strip()
        acknowledge = args.ack_migration or input('Schema acknowledgement FROM:TO (empty if unchanged): ').strip()
        upgrade(config, archive, checksum, acknowledge)
    elif action == 'domain-agent':
        domain_agent()
    elif action == 'recover':
        recover(config, args.defer_ssl)


COMMANDS = {'domain-agent', 'menu', 'status', 'url', 'start', 'stop', 'restart', 'domain', 'port', 'ssl', 'renew', 'password', 'recover',
            'backup', 'restore', 'upgrade', 'logs', 'health', 'version'}


def main():
    # A hardened root umask (027/077) would leave the release, its virtualenv and the panel unreadable to the service user; every secret
    # is written with an explicit mode (write()), so the ordinary 022 is safe here.
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', default='menu', choices=sorted(COMMANDS | {'install', 'verify'}))
    parser.add_argument('--config-file', type=Path, help='Root-owned mode-0600 fresh-install configuration')
    parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--sha256')
    parser.add_argument('--ack-migration')
    parser.add_argument('--domain')
    parser.add_argument('--defer-ssl', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'verify':
            print(json.dumps(verify_release(args.source), indent=2))
            return
        os_check()
        # A host-wide advisory lock prevents concurrent installs/management operations.
        with open('/run/lock/accountingplus.lock', 'a') as lock:
            for _attempt in range(60 if args.command == 'domain-agent' else 1):     # the panel's request waits up to 2 minutes for vip to finish
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(2)
            else:
                if args.command == 'domain-agent':
                    (DOMAIN_OPS / 'request.json').unlink(missing_ok=True)
                    write(DOMAIN_OPS / 'result.json', json.dumps({'ok': False, 'error': 'vip is open on the server; close it and try again'}) + '\n', 0o644)
                raise Error('Another AccountingPlus administrative operation is running.')
            if args.command == 'install':
                install(args.source, args.config_file)
            else:
                manage(args)
    except (Error, OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        # Driver/network exception details can contain credentials. Explicit Error messages are safe.
        exc = sys.exc_info()[1]
        print('ERROR: ' + (str(exc) if isinstance(exc, Error) else type(exc).__name__ + ': operation failed; preserve state and consult recovery guide.'), file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
