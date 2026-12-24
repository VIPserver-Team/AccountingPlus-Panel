import json

SECRET_FIELDS = frozenset({
    "password", "user_password", "user-password", "secret", "shared_secret",
    "nt_hash", "nt_hash_ref", "nt_key", "nt_key_hex", "mschap", "chap", "radius_token", "token",
    "authorization", "ms-chap2-response", "ms-chap-challenge",
})


def redact(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower().replace("_", "-") in {name.replace("_", "-") for name in SECRET_FIELDS} or str(key).lower() in SECRET_FIELDS:
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = redact(item)
        return cleaned
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def safe_fields(fields: dict) -> str:
    return json.dumps(redact(fields), sort_keys=True, default=str)
