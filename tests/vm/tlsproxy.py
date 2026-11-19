#!/usr/bin/env python3
"""A TLS-terminating TCP proxy for testing tess-s3d behind TLS (§20.4).

tlsproxy.py LISTEN_PORT TARGET_HOST:TARGET_PORT CERT KEY

Clients that see HTTPS send what they send in production (boto3:
aws-chunked bodies with checksums in trailers); production deployments put
haproxy or nginx there instead.
"""

import asyncio
import ssl
import sys


async def pipe(r, w):
    try:
        while data := await r.read(1 << 16):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def main():
    port, target, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
    th, tp = target.rsplit(":", 1)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(cert, key)

    async def conn(cr, cw):
        try:
            sr, sw = await asyncio.open_connection(th, int(tp))
        except OSError:
            cw.close()
            return
        await asyncio.gather(pipe(cr, sw), pipe(sr, cw))

    srv = await asyncio.start_server(conn, "0.0.0.0", port, ssl=ctx)
    print(f"tlsproxy: :{port} -> {target}", flush=True)
    async with srv:
        await srv.serve_forever()


asyncio.run(main())
