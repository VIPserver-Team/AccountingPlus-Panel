"""Running the installers and every other privileged operation as a NON-root SSH user, through an explicitly validated, non-interactive sudo.

Root over SSH is not required. When the SSH user is not `root`, every command of the server operations is run as `sudo -n -- sh -c '<command>'`: `-n` never prompts, so a missing
permission is an immediate, exact answer instead of a hang or a repeated question. AccountingPlus never edits sudoers, never asks for the user's password to type into sudo, never turns
on root login and never weakens SSH: if the account cannot do what the installer needs, the answer names the missing capability and what the server's administrator must provide.

The elevation is probed (read only) when a server is tested or registered and recorded with its facts; a command that is refused by sudo at run time raises `PrivilegeError` carrying the
same reason code, so a job stops at once with the exact requirement.
"""
import shlex

# Appended to the connection test: who we are, and whether `sudo -n` gives a root shell. Prints `elevation=root|sudo|none` and, when none, `privilege_reason=<code>`.
PROBE = (
    '; echo "user=$(id -un 2>/dev/null)"; '
    'if [ "$(id -u)" = 0 ]; then echo elevation=root; '
    'elif ! command -v sudo >/dev/null 2>&1; then echo elevation=none; echo privilege_reason=sudo_not_installed; '
    'else out=$(sudo -n sh -c "id -u" 2>&1); code=$?; '
    'if [ "$code" = 0 ] && [ "$out" = 0 ]; then echo elevation=sudo; '
    'else echo elevation=none; case "$out" in '
    '*"a password is required"*|*"terminal is required"*) echo privilege_reason=sudo_password_required;; '
    '*"not in the sudoers"*|*"not allowed"*|*"may not run"*|*"is not allowed to"*) echo privilege_reason=sudo_not_permitted;; '
    '*) echo privilege_reason=sudo_failed;; esac; fi; fi')

REASONS = ("sudo_not_installed", "sudo_password_required", "sudo_not_permitted", "sudo_failed")


class PrivilegeError(ValueError):
    """The SSH user cannot elevate. `str(error)` is the reason code (shown to the Owner through errorText); `detail` is the tail of what the server answered, for the log."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail[-300:]


def needs_elevation(user: str) -> bool:
    return (user or "root") != "root"


def wrap(command: str) -> str:
    return "sudo -n -- sh -c " + shlex.quote(command)


def classify(output: str) -> str | None:
    """The reason code when `output` is sudo itself refusing (never when a command that sudo ran printed something), else None."""
    text = (output or "").lower()
    if "sudo" not in text and "is not allowed to execute" not in text and "is not in the sudoers file" not in text:
        return None                                       # sudo's own refusal for a user whose rules do not cover the command carries no "sudo" word ("Sorry, user x is not allowed to execute ...")
    if "a password is required" in text or "terminal is required" in text:
        return "sudo_password_required"
    if "not in the sudoers" in text or "not allowed to" in text or "may not run" in text or "is not allowed" in text:
        return "sudo_not_permitted"
    if "sudo: command not found" in text or "sudo: not found" in text:
        return "sudo_not_installed"
    if "sudo: " in text and ("sorry" in text or "unable to" in text or "no tty" in text):
        return "sudo_failed"
    return None


def elevated(run):
    """`run` wrapped so that each command runs through sudo; a refusal by sudo raises PrivilegeError at once."""
    def wrapped(command: str, timeout: int = 60, stdin=None):
        status, out = run(wrap(command), timeout, stdin) if stdin is not None else run(wrap(command), timeout)
        if status != 0:
            reason = classify(out)
            if reason:
                raise PrivilegeError(reason, out)
        return status, out
    wrapped.elevated = True
    wrapped.inner = run
    return wrapped


def from_facts(facts: dict) -> dict:
    """What a test said about privilege: {"elevation": root|sudo|none|unknown, "reason": code, "user": name}."""
    return {"elevation": facts.get("elevation") or "unknown", "reason": facts.get("privilege_reason", ""), "user": facts.get("user", "")}
