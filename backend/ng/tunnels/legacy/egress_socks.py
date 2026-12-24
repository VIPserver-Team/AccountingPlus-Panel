# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/egress_socks.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original, with one deliberate change in destination(): IPv4 addresses are tried
# first and each address gets 5 s instead of 10. On the real exit IPv6 resolves but does not connect, and trying it first cost about
# 6 s on every new connection (found with the Diagnose action, 2026-11-02). Public-address filtering and the numeric connect are as before.
"""Private loopback TCP SOCKS endpoint for owned reverse-port transports.

Not a tunnel engine. Only the foreign endpoint opens Internet destinations;
the selected transport carries SOCKS bytes from the Iran provider. No UDP,
request logging, authentication material, or public listener is supported.
"""
import asyncio
import ipaddress
import socket
import struct
import sys


async def destination(host, port):
    addresses = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM)
    public = [address for address in addresses
              if ipaddress.ip_address(address[4][0]).is_global
              and not ipaddress.ip_address(address[4][0]).is_multicast]
    if not public:
        raise ValueError('internet_destination_required')
    # Connect to the resolved numeric address: no second DNS lookup/rebinding. IPv4 first (stable sort keeps the resolver's order within
    # each family): an IPv6 route that resolves but does not connect would otherwise cost seconds per connection.
    for family, _, _, _, address in sorted(public, key=lambda item: item[0] != socket.AF_INET):
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(address[0], port, family=family), 5)
        except (OSError, asyncio.TimeoutError):
            continue
    raise OSError('destination_unreachable')


async def relay(reader, writer):
    while True:
        data = await asyncio.wait_for(reader.read(65536), 300)
        if not data:
            return
        writer.write(data)
        await writer.drain()


async def handle(reader, writer):
    remote = None
    tasks = []
    try:
        version, count = await asyncio.wait_for(reader.readexactly(2), 10)
        methods = await asyncio.wait_for(reader.readexactly(count), 10)
        if version != 5 or 0 not in methods:
            writer.write(b'\x05\xff'); await writer.drain(); return
        writer.write(b'\x05\x00'); await writer.drain()
        version, command, reserved, kind = await asyncio.wait_for(reader.readexactly(4), 10)
        if (version, command, reserved) != (5, 1, 0):
            raise ValueError('tcp_connect_only')
        if kind == 1:
            host = socket.inet_ntop(socket.AF_INET, await asyncio.wait_for(reader.readexactly(4), 10))
        elif kind == 4:
            host = socket.inet_ntop(socket.AF_INET6, await asyncio.wait_for(reader.readexactly(16), 10))
        elif kind == 3:
            count = (await asyncio.wait_for(reader.readexactly(1), 10))[0]
            host = (await asyncio.wait_for(reader.readexactly(count), 10)).decode('ascii')
        else:
            raise ValueError('invalid_address')
        port = struct.unpack('!H', await asyncio.wait_for(reader.readexactly(2), 10))[0]
        if not port:
            raise ValueError('invalid_port')
        incoming, remote = await asyncio.wait_for(destination(host, port), 15)
        writer.write(b'\x05\x00\x00\x01' + b'\x00' * 6); await writer.drain()
        tasks = [asyncio.create_task(relay(reader, remote)),
                 asyncio.create_task(relay(incoming, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (OSError, ValueError, UnicodeError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        try:
            writer.write(b'\x05\x01\x00\x01' + b'\x00' * 6); await writer.drain()
        except OSError:
            pass
    finally:
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for stream in (remote, writer):
            if stream:
                stream.close()


async def serve(port, bind='127.0.0.1'):
    slots = asyncio.Semaphore(256)

    async def bounded(reader, writer):
        if slots.locked():
            writer.close(); return
        async with slots:
            try:
                await asyncio.wait_for(handle(reader, writer), 3600)
            finally:
                writer.close()

    address = ipaddress.ip_address(bind)
    if bind != '127.0.0.1' and address not in ipaddress.ip_network('198.18.0.0/15'):
        raise ValueError('owned_listener_required')
    server = await asyncio.start_server(bounded, bind, port, limit=65536)
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    port = int(sys.argv[1])
    if not 1024 <= port <= 65535:
        raise SystemExit('invalid_port')
    asyncio.run(serve(port, sys.argv[2] if len(sys.argv) == 3 else '127.0.0.1'))
