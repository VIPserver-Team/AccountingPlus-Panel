"""Request/job-local Sanaei sessions. Never shared across threads, actors or jobs."""
from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
from functools import wraps

_active = ContextVar('sanaei_operation', default=None)

@contextmanager
def operation():
    if _active.get() is not None:
        yield
        return
    with ExitStack() as stack:
        token = _active.set(({}, stack))
        try:
            yield
        finally:
            _active.reset(token)

def cached(key, factory):
    state = _active.get()
    if state is None:
        return factory()
    clients, stack = state
    if key not in clients:
        client = factory()
        stack.enter_context(client.batch())
        clients[key] = client
    return clients[key]

def batched(fn):
    @wraps(fn)
    def run(*args, **kwargs):
        with operation():
            return fn(*args, **kwargs)
    return run

def shared_ssh(runner):
    state = _active.get()
    if state is None:
        return runner
    from ng.tunnels.ssh import ServerRunner
    from ng.ras.sanaei_ssh import SharedSSH
    if not isinstance(runner, ServerRunner):
        return runner
    import hashlib
    key=('ssh',runner.host,runner.port,runner.user,runner.auth_kind,hashlib.sha256((runner.secret+runner.host_key).encode()).hexdigest())
    if key not in state[0]:
        state[0][key]=state[1].enter_context(SharedSSH(runner))
    return state[0][key]

def https_transport(endpoint):
    state=_active.get()
    from ng.ras.transport import HttpsTransport
    if state is None:
        return HttpsTransport(endpoint)
    from ng.ras.sanaei_https import transport
    return transport(endpoint,state[1])
