"""MD4, used only for the MSCHAPv2 NT hash.

OpenSSL 3 does not expose MD4 through hashlib unless the legacy provider is
loaded. The NT hash is MD4(UTF-16LE(password)), so the implementation lives here.
"""
import struct


def md4(data: bytes) -> bytes:
    def left(value: int, count: int) -> int:
        return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF

    message = bytearray(data)
    bit_length = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF
    message.append(0x80)
    while len(message) % 64 != 56:
        message.append(0)
    message += struct.pack("<Q", bit_length)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for offset in range(0, len(message), 64):
        block = list(struct.unpack("<16I", message[offset:offset + 64]))
        a, b, c, d = state
        for i in range(16):
            a = (a + ((b & c) | (~b & d)) + block[i]) & 0xFFFFFFFF
            a = left(a, (3, 7, 11, 19)[i % 4])
            a, b, c, d = d, a, b, c
        order = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        for i in range(16):
            a = (a + ((b & c) | (b & d) | (c & d)) + block[order[i]] + 0x5A827999) & 0xFFFFFFFF
            a = left(a, (3, 5, 9, 13)[i % 4])
            a, b, c, d = d, a, b, c
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i in range(16):
            a = (a + (b ^ c ^ d) + block[order[i]] + 0x6ED9EBA1) & 0xFFFFFFFF
            a = left(a, (3, 9, 11, 15)[i % 4])
            a, b, c, d = d, a, b, c
        state[0] = (state[0] + a) & 0xFFFFFFFF
        state[1] = (state[1] + b) & 0xFFFFFFFF
        state[2] = (state[2] + c) & 0xFFFFFFFF
        state[3] = (state[3] + d) & 0xFFFFFFFF
    return struct.pack("<4I", *state)
