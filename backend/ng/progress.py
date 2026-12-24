"""Step reporting for long remote operations. Engines call `note()`; it does nothing unless a job bound a recorder."""
import contextvars

_recorder = contextvars.ContextVar("ng_progress_recorder", default=None)


def note(step: str, status: str = "running", detail: str = "") -> None:
    recorder = _recorder.get()
    if recorder is not None:
        recorder(step, status, detail)


def bind(recorder):
    return _recorder.set(recorder)


def unbind(token) -> None:
    _recorder.reset(token)
