"""Optional ntfy transport for signed Latch envelopes.

Topics and all server responses are untrusted. Authentication is performed by
Latch signatures at the recipient. ntfy cache retention is not durable delivery.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.parse
import urllib.request
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from .secure_mail import canonical, seal, verify_envelope

_TOPIC = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_MAX_MESSAGE = 4096
_MAX_RESPONSE = 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class ReceivedMessage:
    sender: str
    message_id: str
    text: str


class NtfyTransport:
    def __init__(self, origin="https://ntfy.sh", *, allow_local_http=False):
        url = urllib.parse.urlsplit(origin)
        local = allow_local_http and url.scheme == "http" and url.hostname == "127.0.0.1"
        if not ((url.scheme == "https" or local) and url.hostname and not url.username
                and not url.password and url.path in ("", "/") and not url.query and not url.fragment):
            raise ValueError("expected a trusted HTTPS origin")
        self.origin = origin.rstrip("/")
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                 urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def _url(self, topic):
        if not isinstance(topic, str) or not _TOPIC.fullmatch(topic):
            raise ValueError("invalid topic")
        return self.origin + "/" + topic

    def publish(self, topic, envelope, sender_descriptor):
        verify_envelope(envelope, sender_descriptor)
        body = canonical(envelope)
        if len(body) > _MAX_MESSAGE:
            raise ValueError("envelope exceeds ntfy message limit")
        request = urllib.request.Request(self._url(topic), data=body, method="POST",
                                         headers={"Content-Type": "text/plain; charset=utf-8",
                                                  "X-Firebase": "no"})
        with self.opener.open(request, timeout=10) as response:
            data = response.read(8193)
            if len(data) > 8192:
                raise ValueError("oversized publish response")
            try:
                event = json.loads(data)
            except (ValueError, RecursionError) as exc:
                raise ValueError("invalid publish response") from exc
            if (not isinstance(event, dict) or event.get("event") != "message" or event.get("topic") != topic
                    or not isinstance(event.get("id"), str) or not 1 <= len(event["id"]) <= 128):
                raise ValueError("unexpected publish response")
            return event["id"]

    def send(self, topic, identity, sender_descriptor, recipient_descriptor, peer_id, text):
        if sender_descriptor.get("peer_id") != identity.peer_id:
            raise ValueError("sender identity mismatch")
        return self.publish(topic, seal(identity, recipient_descriptor, peer_id, text), sender_descriptor)

    def read_envelopes(self, topic, recipient_peer_id, trusted_senders):
        """Read verified envelopes without claiming them. The cache may contain duplicates."""
        return [envelope for _, envelope in self.read_events(topic, recipient_peer_id, trusted_senders)]

    def read_events(self, topic, recipient_peer_id, trusted_senders):
        """Return ntfy event IDs with verified envelopes for transport-level replay tracking."""
        request = urllib.request.Request(self._url(topic) + "/json?poll=1&since=all")
        with self.opener.open(request, timeout=10) as response:
            if response.headers.get("X-Messages-Truncated") == "1":
                raise ValueError("ntfy cache response truncated")
            data = response.read(_MAX_RESPONSE + 1)
        if len(data) > _MAX_RESPONSE:
            raise ValueError("oversized poll response")
        result = []
        for line in data.splitlines():
            if len(line) > 8192:
                continue
            try:
                event = json.loads(line)
                if event.get("event") != "message" or event.get("topic") != topic:
                    continue
                event_id = event.get("id")
                if not isinstance(event_id, str) or not 1 <= len(event_id) <= 128:
                    continue
                body = event.get("message")
                if not isinstance(body, str) or len(body.encode("utf-8")) > _MAX_MESSAGE:
                    continue
                envelope = json.loads(body)
                sender = envelope["sender"]
                descriptor = trusted_senders.get(sender)
                if descriptor is None or envelope["recipient"] != recipient_peer_id:
                    continue
                verify_envelope(envelope, descriptor)
                result.append((event_id, envelope))
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError, InvalidTag):
                continue
        return result

    def receive(self, topic, recipient_identity, box_key, trusted_senders, journal):
        """Verify and claim each message once. A crash after claiming can lose processing."""
        result = []
        for envelope in self.read_envelopes(topic, recipient_identity.peer_id, trusted_senders):
            sender = envelope["sender"]
            try:
                plaintext = journal.accept(envelope, trusted_senders[sender], recipient_identity, box_key)
                if plaintext is not None:
                    result.append(ReceivedMessage(sender, envelope["id"], plaintext))
            except (ValueError, TypeError, KeyError, InvalidTag):
                continue
        return result
