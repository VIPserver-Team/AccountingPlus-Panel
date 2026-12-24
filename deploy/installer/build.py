#!/usr/bin/env python3
"""Build an installer archive from an explicitly approved, committed application tree."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def command(argv, cwd=None):
    return subprocess.check_output([str(item) for item in argv], cwd=cwd)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dependency_fingerprint(project):
    extras = project.get('optional-dependencies', {})
    return hashlib.sha256(json.dumps({'python': project['requires-python'], 'dependencies': project['dependencies'],
        'wireguard': extras.get('wireguard', []), 'exports': extras.get('exports', [])}, sort_keys=True).encode()).hexdigest()


def scan_payload(root):
    for path in root.rglob('*'):
        if not path.is_file():
            continue
        if path.name.startswith('.env') or path.suffix.lower() in {'.pem', '.key', '.sqlite', '.sqlite3', '.dump', '.p12', '.pfx'}:
            raise ValueError('Forbidden secret/database file in release: ' + str(path.relative_to(root)))
        content = path.read_bytes()
        patterns = [rb'-----BEGIN (?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY-----\s*\n[A-Za-z0-9+/=]{30,}',
                    rb'\b(?:ghp_|github_pat_)[A-Za-z0-9_]{30,}', rb'\bAKIA[A-Z0-9]{16}\b',
                    rb'\b[0-9]{8,12}:[A-Za-z0-9_-]{35}\b']
        if any(re.search(pattern, content) for pattern in patterns):
            raise ValueError('Possible credential in release: ' + str(path.relative_to(root)))


def build(commit, output, allow_dirty=False, version=None):
    if version is not None and not re.fullmatch(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-rc\.[1-9]\d*)?", version):
        raise SystemExit("Version must be a vMAJOR.MINOR.PATCH tag, optionally with -rc.N for a release candidate.")
    installer_dirty = bool(command(['git', 'status', '--porcelain', '--', 'deploy/installer', 'docs/installer'], REPO))
    if installer_dirty and not allow_dirty:
        raise SystemExit('Commit installer/doc changes before packaging, or explicitly use --allow-dirty for a development artifact.')
    revision = command(['git', 'rev-parse', '--verify', commit + '^{commit}'], REPO).decode().strip()
    epoch = int(command(['git', 'show', '-s', '--format=%ct', revision], REPO))
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='accountingplus-build-') as tmp:
        root = Path(tmp) / 'release'
        root.mkdir()
        # A git archive never includes the current working tree's uncommitted application changes.
        source = command(['git', 'archive', revision, 'backend', 'frontend', 'deploy/freeradius', 'pyproject.toml'], REPO)
        with tarfile.open(fileobj=io.BytesIO(source)) as archive:
            archive.extractall(root, filter='data')
        # Rebuild tracked frontend output in temporary storage; never alter frontend/dist in any worktree.
        shutil.rmtree(root / 'frontend/dist', ignore_errors=True)
        command(['npm', 'ci', '--ignore-scripts', '--no-audit', '--no-fund'], root / 'frontend')
        command(['npm', 'run', 'build'], root / 'frontend')
        shutil.rmtree(root / 'frontend/node_modules')
        # Only installer-specific files are taken from this independent development branch.
        installer = root / 'deploy/installer'
        installer.mkdir(parents=True)
        for name in ('install.sh', 'accountingplus.py', 'application.py', 'example.json'):
            shutil.copy2(HERE / name, installer / name)
        if (REPO / 'docs/installer').exists():
            shutil.copytree(REPO / 'docs/installer', root / 'docs/installer')
        lock = HERE / 'requirements.lock'
        if not lock.is_file():
            raise SystemExit('Generate deploy/installer/requirements.lock with lock.py before packaging.')
        project = tomllib.loads((root / 'pyproject.toml').read_text())['project']
        if '# Dependency metadata SHA-256: ' + dependency_fingerprint(project) not in lock.read_text().splitlines():
            raise SystemExit('Dependency metadata differs from the reviewed lock. Regenerate lock.py --app-commit APPROVED_COMMIT, review and test it.')
        shutil.copy2(lock, root / 'requirements.lock')
        scan_payload(root)
        schema = re.search(r'^HEAD = "(\d+)"', (root / 'backend/ng/migrate.py').read_text(), re.M).group(1)
        (root / 'DEPLOYED_REVISION').write_text(json.dumps({'commit': revision, 'schema_head': schema, 'version': version,
                                                        'installed_by': 'AccountingPlus installer candidate'}) + '\n')
        metadata = {'format': 1, 'candidate': True, 'application_commit': revision,
                    'installer_commit': command(['git', 'rev-parse', 'HEAD'], REPO).decode().strip(),
                    'installer_dirty': installer_dirty,
                    'schema': schema, 'version': version, 'ubuntu': ['24.04'], 'architectures': ['amd64'],
                    'files': {str(path.relative_to(root)): sha(path) for path in sorted(root.rglob('*')) if path.is_file()}}
        (root / 'release.json').write_text(json.dumps(metadata, sort_keys=True, indent=2) + '\n')
        name = f'accountingplus-{revision[:12]}-installer-{metadata["installer_commit"][:12]}-rc.tar.gz'
        target = output / name
        # Fixed timestamps/owners/order make repeated builds of the same inputs deterministic.
        with target.open('wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=epoch) as compressed:
            with tarfile.open(fileobj=compressed, mode='w') as archive:
                for path in sorted(root.rglob('*')):
                    if path.is_file():
                        info = archive.gettarinfo(str(path), arcname=str(path.relative_to(root)))
                        info.uid = info.gid = 0
                        info.uname = info.gname = ''
                        info.mtime = epoch
                        info.mode = 0o755 if path.name == 'install.sh' else 0o644
                        with path.open('rb') as stream:
                            archive.addfile(info, stream)
        checksum = sha(target)
        (output / (name + '.sha256')).write_text(checksum + '  ' + name + '\n')
        entry = output / 'accountingplus-bootstrap.py'
        shutil.copy2(HERE / 'bootstrap.py', entry)
        (output / (entry.name + '.sha256')).write_text(sha(entry) + '  ' + entry.name + '\n')
        print(json.dumps({'bootstrap': str(entry), 'bootstrap_sha256': sha(entry), 'archive': str(target), 'sha256': checksum, 'application_commit': revision,
                          'installer_dirty': metadata['installer_dirty']}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app-commit', required=True, help='Owner-approved committed application revision')
    parser.add_argument('--version', help='Stable release tag, such as v1.2.3')
    parser.add_argument('--output', type=Path, required=True, help='Output outside all application worktrees')
    parser.add_argument('--allow-dirty', action='store_true', help='Development artifacts only; not for distribution')
    args = parser.parse_args()
    build(args.app_commit, args.output.resolve(), args.allow_dirty, args.version)
