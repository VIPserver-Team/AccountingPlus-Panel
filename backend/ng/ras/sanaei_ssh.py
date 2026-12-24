"""Operation-scoped SSH multiplexing for Sanaei only; retains the existing host-key/auth policy."""
import os
import shutil
import subprocess
import tempfile

class SharedSSH:
    def __init__(self, runner):
        self.runner = runner
        self.work = tempfile.mkdtemp(prefix='ng-sanaei-', dir='/dev/shm' if os.path.isdir('/dev/shm') else None)
        self.socket = os.path.join(self.work, 'socket')
        # The existing runner creates pinned known_hosts/askpass/private key with restrictive modes.
        try:
            self.argv, self.env = runner._argv(self.work, 'true')
        except Exception:
            shutil.rmtree(self.work,ignore_errors=True)
            raise
        self.argv = self.argv[:-1]
        self.argv[1:1] = ['-o', 'ControlMaster=auto', '-o', 'ControlPersist=30', '-o', 'ControlPath='+self.socket]

    def __enter__(self):
        return self

    def __call__(self, command, timeout=60, stdin=None):
        try:
            done = subprocess.run(self.argv+[command], input=stdin or '', text=True, capture_output=True,
                                  env=self.env, timeout=timeout+20, check=False)
            return done.returncode, ((done.stdout or '')+(done.stderr or '' if done.returncode else ''))[:4_200_000]
        except (OSError, subprocess.TimeoutExpired):
            return 255, 'ssh_operation_failed'

    def __exit__(self, *exc):
        try:
            subprocess.run(['ssh','-F','/dev/null','-S',self.socket,'-O','exit','-p',str(self.runner.port),
                            self.runner.user+'@'+self.runner.host], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            shutil.rmtree(self.work, ignore_errors=True)
