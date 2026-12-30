"""Compare Iroh ID discovery and explicit relay hints without exposing identities."""
import asyncio
import json
import iroh


async def main():
    opts = lambda: iroh.EndpointOptions(preset=iroh.preset_n0(), alpns=[b"latch-mail/1"])
    receiver = await iroh.Endpoint.bind(opts())
    sender = await iroh.Endpoint.bind(opts())
    try:
        async with asyncio.timeout(45):
            await asyncio.gather(receiver.online(), sender.online())
        addr = receiver.addr()
        for label, target in (
            ("id_only", iroh.EndpointAddr(id=receiver.id(), relay_url=None, addresses=[])),
            ("relay_hint", iroh.EndpointAddr(id=receiver.id(), relay_url=addr.relay_url(), addresses=[])),
        ):
            async def accept():
                incoming = await receiver.accept_next()
                return await (await incoming.accept()).connect()
            task = asyncio.create_task(accept())
            try:
                async with asyncio.timeout(20):
                    conn = await sender.connect(target, b"latch-mail/1")
                    other = await task
                    conn.close(0, b"done")
                    other.close(0, b"done")
                print(json.dumps({"mode": label, "status": "connected"}), flush=True)
            except Exception as exc:
                print(json.dumps({"mode": label, "status": "failed", "error": type(exc).__name__}), flush=True)
            finally:
                task.cancel()
    finally:
        await sender.close()
        await receiver.close()


if __name__ == "__main__":
    asyncio.run(main())
