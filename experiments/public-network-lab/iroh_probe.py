"""Iroh clients on separate Docker networks using the public default relay service."""
import asyncio
import sys
import time
import iroh
import bench


async def main():
    role = sys.argv[1]
    start = time.perf_counter()
    endpoint = await iroh.Endpoint.bind(iroh.EndpointOptions(
        preset=iroh.preset_n0(), bind_addr="0.0.0.0:0", alpns=[b"latch-public-probe/1"]))
    connection = None
    try:
        async with asyncio.timeout(180):
            await endpoint.online()
            if role == "receiver":
                addr = endpoint.addr()
                if not addr.relay_url():
                    raise RuntimeError("public_relay_unavailable")
                bench.publish("public-iroh.json", {"id": str(endpoint.id()), "relay": addr.relay_url()})
                incoming = await endpoint.accept_next()
                connection = await (await incoming.accept()).connect()
                stream = await connection.accept_bi()
            else:
                info = await bench.wait_file("public-iroh.json")
                connection = await endpoint.connect(iroh.EndpointAddr(
                    id=iroh.EndpointId.from_string(info["id"]), relay_url=info["relay"], addresses=[]),
                    b"latch-public-probe/1")
                stream = await connection.open_bi()
            wire = bench.IrohWire(stream)
            if role == "sender":
                bench.MODE = "iroh-public"
                await bench.send(wire, round((time.perf_counter()-start)*1000, 3))
                bench.publish("done.json", {})
            else:
                await bench.receive(wire)
                await bench.wait_file("done.json")
            bench.log(mode="iroh-public", role=role, status="completed", path_count=len(connection.paths()))
    finally:
        if connection:
            connection.close(0, b"done")
        await endpoint.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        bench.log(mode="iroh-public", status="failed", error=type(exc).__name__, detail=str(exc)[:160])
        raise
