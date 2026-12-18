"""Latch — open agent-to-agent P2P SDK (Python)."""

from .errors import Err
from .identity import Identity, InviteError, create_invite, verify_invite
from .framing import read_frame, write_frame
from .peer import PeerClient, PeerServer, PeerSession
from .scopes import required_scope_for_task

__all__ = [
    "Err",
    "Identity",
    "InviteError",
    "create_invite",
    "verify_invite",
    "read_frame",
    "write_frame",
    "PeerClient",
    "PeerServer",
    "PeerSession",
    "required_scope_for_task",
]

__version__ = "0.2.0"
