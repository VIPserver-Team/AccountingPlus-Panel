from ng.security.md4 import md4
from ng.security.mschap import authenticator_response, challenge_hash, nt_response
from ng.security.passwords import nt_password_hash

AUTH = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
PEER = bytes.fromhex("21402324255E262A28295F2B3A337C7E")
NT_RESPONSE = bytes.fromhex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
PASSWORD_HASH = bytes.fromhex("44EBBA8D5312B8D611474411F56989AE")


def test_md4_empty_and_known_nt_hash():
    assert md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert nt_password_hash("password").hex() == "8846f7eaee8fb117ad06bdd830b7586c"


def test_rfc2759_vector():
    assert nt_password_hash("clientPass") == PASSWORD_HASH
    assert challenge_hash(PEER, AUTH, "User") == bytes.fromhex("D02E4386BCE91226")
    assert nt_response(AUTH, PEER, "User", PASSWORD_HASH) == NT_RESPONSE
    assert authenticator_response(PASSWORD_HASH, NT_RESPONSE, PEER, AUTH, "User") == "S=407A5589115FD0D6209F510FE9C04566932CDA56"
