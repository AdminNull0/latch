import asyncio
import os

import pytest

pytest.importorskip("aioice")
pytest.importorskip("aioquic")

from latch.identity import Identity, InviteError
from latch.ice import IceLink, verify_offer
from latch.peer import PeerClient, PeerServer
from latch.quic import QuicGateway, quic_dialer
from latch.stun import StunResponder


def test_ice_signed_offer_and_quic_bridge():
    if os.environ.get("LATCH_ICE_TEST") != "1":
        pytest.skip("requires an isolated Docker bridge network")

    async def exercise():
        target, client, stranger = (Identity.generate() for _ in range(3))
        server = PeerServer(target)
        _, port = server.start()
        gateway = QuicGateway(target, port)
        gateway.start()
        stun_transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            StunResponder, local_addr=("127.0.0.1", 0))
        stun = ("127.0.0.1", stun_transport.get_extra_info("sockname")[1])
        left = IceLink(target, client.peer_id, controlling=False, allow_private=True, stun_server=stun)
        right = IceLink(client, target.peer_id, controlling=True, allow_private=True, stun_server=stun)
        try:
            target_offer, client_offer = await asyncio.gather(left.offer(), right.offer())
            assert any(c.type == "srflx" for c in left.connection.local_candidates)
            with pytest.raises(InviteError):
                verify_offer(target_offer, stranger.peer_id)
            with pytest.raises(InviteError):
                verify_offer(target_offer[:-3] + "xxx", target.peer_id)
            await asyncio.gather(left.connect(client_offer), right.connect(target_offer))
            await left.udp_bridge(target_port=gateway.port)
            local_port = await right.udp_bridge()
            token = server.invite(advertise_host="127.0.0.1", subject_peer_id=client.peer_id,
                                  scopes=["tool.echo"])
            dialer = quic_dialer(gateway.invite("127.0.0.1"), target.peer_id, local_proxy_port=local_port)
            peer = PeerClient(client, expected_peer_id=target.peer_id, dialer=dialer)
            result = await asyncio.to_thread(peer.ask, token, task="tool.echo", args={"ice": True})
            assert result["payload"]["echo"]["ice"] is True
        finally:
            await asyncio.gather(left.close(), right.close())
            stun_transport.close()
            gateway.stop()
            server.stop()

    asyncio.run(exercise())
