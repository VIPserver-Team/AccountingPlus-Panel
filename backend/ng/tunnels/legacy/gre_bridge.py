# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/gre_bridge.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""Loopback TCP bridge bound to the owned GRE source, never a direct exit."""
import asyncio
import ipaddress
import sys
from socks import relay


async def serve(port, source, peer, remote_port):
    slots = asyncio.Semaphore(256)

    async def handle(reader, writer):
        remote = None
        tasks = []
        try:
            if slots.locked():
                return
            async with slots:
                incoming, remote = await asyncio.wait_for(asyncio.open_connection(
                    peer, remote_port, local_addr=(source, 0)), 10)
                tasks = [asyncio.create_task(relay(reader, remote)), asyncio.create_task(relay(incoming, writer))]
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            for stream in (remote, writer):
                if stream:
                    stream.close()

    listener = await asyncio.start_server(handle, '127.0.0.1', port)
    async with listener:
        await listener.serve_forever()


if __name__ == '__main__':
    port, source, peer, remote = sys.argv[1:]
    if not all(ipaddress.ip_address(ip) in ipaddress.ip_network('198.18.0.0/15') for ip in (source, peer)):
        raise SystemExit('owned_gre_address_required')
    asyncio.run(serve(int(port), source, peer, int(remote)))
