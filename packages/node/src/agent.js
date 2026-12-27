import { prepareTask, readTask, prepareResult, readResult } from './tasks.js'

/** Explicit task operations. The application owns authorization and persistence. */
export class Agent {
  constructor(identity, boxKey, descriptor, transport) {
    this.identity = identity
    this.boxKey = boxKey
    this.descriptor = descriptor
    this.transport = transport
  }
  async delegate(topic, peerDescriptor, action, args) {
    const envelope = await prepareTask(this.identity, peerDescriptor, peerDescriptor.peer_id, action, args)
    await this.transport.publish(topic, envelope, this.descriptor)
    return envelope
  }
  readTask(envelope, senderDescriptor) {
    return readTask(envelope, senderDescriptor, this.identity, this.boxKey)
  }
  async respond(topic, requesterDescriptor, taskId, status, result) {
    const envelope = await prepareResult(this.identity, requesterDescriptor, taskId, status, result)
    await this.transport.publish(topic, envelope, this.descriptor)
    return envelope
  }
  readResult(envelope, responderDescriptor, originalTask) {
    return readResult(envelope, responderDescriptor, this.identity, this.boxKey, originalTask)
  }
}
