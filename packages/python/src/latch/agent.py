"""Explicit A2A operations. Applications own authorization and persistence."""
from .tasks import prepare_task, read_task, prepare_result, read_result


class Agent:
    def __init__(self, identity, box_key, descriptor, transport):
        self.identity, self.box_key = identity, box_key
        self.descriptor, self.transport = descriptor, transport

    def delegate(self, topic, peer_descriptor, action, arguments):
        envelope = prepare_task(self.identity, peer_descriptor, peer_descriptor["peer_id"], action, arguments)
        self.transport.publish(topic, envelope, self.descriptor)
        return envelope

    def read_task(self, envelope, sender_descriptor):
        return read_task(envelope, sender_descriptor, self.identity, self.box_key)

    def respond(self, topic, requester_descriptor, task_id, *, status, result):
        envelope = prepare_result(self.identity, requester_descriptor, task_id, status=status, result=result)
        self.transport.publish(topic, envelope, self.descriptor)
        return envelope

    def read_result(self, envelope, responder_descriptor, original_task):
        return read_result(envelope, responder_descriptor, self.identity, self.box_key, original_task)
