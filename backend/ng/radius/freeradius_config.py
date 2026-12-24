"""Edit the packaged clients.conf without leaving the stock secret enabled."""


def harden_clients(text: str, secret: str) -> str:
    """Set BlastRADIUS flags and replace the stock localhost secret.

    Commented examples that still mention the stock secret are left as comments.
    """
    if len(secret) < 16 or any(character.isspace() for character in secret):
        raise ValueError("secret_unusable")
    ipv4 = "\n\tsecret = testing123\n"
    ipv6 = "\n\tsecret\t\t= testing123\n"
    if ipv4 not in text or ipv6 not in text:
        raise ValueError("stock_client_missing")
    flags = "\n\trequire_message_authenticator = yes\n\tlimit_proxy_state = yes\n"
    text = text.replace(ipv4, f"\n\tsecret = {secret}{flags}", 1)
    text = text.replace(ipv6, f"\n\tsecret\t\t= {secret}{flags}", 1)
    return text
