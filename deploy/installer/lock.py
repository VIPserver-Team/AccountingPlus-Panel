#!/usr/bin/env python3
"""Resolve and hash binary Python dependencies for Ubuntu 24.04 amd64 and arm64.

Run with Python 3.12 in an isolated build environment. No dependencies are installed.
Review/commit lock changes; release installation requires every resolved wheel hash.
"""
import hashlib
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from email.parser import Parser
from build import dependency_fingerprint

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app-commit', default='HEAD', help='Committed application dependency metadata to resolve')
    args = parser.parse_args()
    revision = subprocess.check_output(['git', 'rev-parse', '--verify', args.app_commit + '^{commit}'], cwd=ROOT).decode().strip()
    project = tomllib.loads(subprocess.check_output(['git', 'show', revision + ':pyproject.toml'], cwd=ROOT).decode())['project']
    extras = project.get('optional-dependencies', {})
    requirements = project['dependencies'] + extras.get('wireguard', []) + extras.get('exports', [])
    resolved = {}
    with tempfile.TemporaryDirectory(prefix='accountingplus-wheels-') as temp:
        for architecture in ('x86_64', 'aarch64'):
            folder = Path(temp) / architecture
            folder.mkdir()
            subprocess.run([sys.executable, '-m', 'pip', 'download', '--only-binary=:all:', '--python-version', '3.12',
                            '--platform', 'manylinux2014_' + architecture, '--platform', 'manylinux_2_28_' + architecture,
                            '--implementation', 'cp', '--abi', 'cp312', '--dest', str(folder),
                            *requirements, 'setuptools==80.9.0', 'wheel==0.45.1'], check=True)
            for wheel in folder.glob('*.whl'):
                with zipfile.ZipFile(wheel) as archive:
                    name = next(name for name in archive.namelist() if name.endswith('.dist-info/METADATA'))
                    metadata = Parser().parsestr(archive.read(name).decode())
                package = metadata['Name'].lower().replace('_', '-')
                version = metadata['Version']
                if package == 'vpnplus-nextgen':
                    continue
                entry = resolved.setdefault(package, {'version': version, 'hashes': set()})
                if entry['version'] != version:
                    raise SystemExit('Architecture dependency versions differ; resolve explicitly before release.')
                entry['hashes'].add(hashlib.sha256(wheel.read_bytes()).hexdigest())
    lines = ['# Python 3.12 / Ubuntu 24.04 amd64+arm64; regenerate using deploy/installer/lock.py.']
    lines.append('# Dependency metadata SHA-256: ' + dependency_fingerprint(project))
    for name, entry in sorted(resolved.items()):
        lines.append(name + '==' + entry['version'] + ' \\\n    ' + ' \\\n    '.join('--hash=sha256:' + value for value in sorted(entry['hashes'])))
    (HERE / 'requirements.lock').write_text('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main()
