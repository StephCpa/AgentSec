"""RDQ3: one signed delivery, query or retirement exchange over loopback mTLS.

A verified response is input to the sender's durable confirmation; receiving
it does not advance the sender's frontier. No retry, downgrade or error frame.
"""
import hashlib
import socket
import socketserver
import ssl
import struct
import threading
import time

from delivery_transport import public
from ledger import Rejected
from pq_retention import PQRetentionRecipient, delivery, r
from pq_wire import inspect_sign1
from wire import decode, encode
from witness_transport import certificate_fingerprint, read_exact, remaining, tls_context

MAGIC = b'RDQ3'
MAX_FRAME = r.MAX_FRAME


def recv_packet(channel, deadline):
    header = read_exact(channel, 8, deadline)
    if header[:4] != MAGIC:
        raise Rejected('INVALID_DELIVERY_FRAME')
    size = struct.unpack('>I', header[4:])[0]
    if not 1 <= size <= MAX_FRAME:
        raise Rejected('DELIVERY_FRAME_LIMIT')
    return read_exact(channel, size, deadline)


def send_packet(channel, raw, deadline):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_FRAME:
        raise Rejected('DELIVERY_FRAME_LIMIT')
    channel.settimeout(remaining(deadline))
    channel.sendall(MAGIC + struct.pack('>I', len(raw)) + raw)


def _response_parser(request, context):
    # Unverified fields select syntax only. Authenticate the entire request
    # (including any signed body) locally before opening a network connection.
    obj = decode(inspect_sign1(r.frame(request))[1])
    if type(obj) is not dict:
        raise Rejected('INVALID_DELIVERY_REQUEST')
    if obj.get('profile') == delivery.PROFILE:
        delivery.parse_attempt(request, context)
        return delivery.parse_receipt
    if obj.get('profile') == r.PROFILE:
        if set(obj) == r.ATTEMPT_FIELDS:
            r.parse_retire_attempt(request, context)
            return r.parse_checkpoint
        if set(obj) == r.QUERY_FIELDS:
            query = r.parse_query(request, context)
            return r.parse_final_receipt if query['kind'] == 'FINAL' else r.parse_checkpoint
    raise Rejected('INVALID_DELIVERY_REQUEST')


class PQDeliveryTLSService:
    def __init__(self, *, recipient_factory, cafile, certfile, keyfile, signer,
                 fault=lambda point: None):
        self.tls = tls_context(cafile, certfile, keyfile, True)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.fault = fault
        inbox = recipient_factory()
        try:
            if not isinstance(inbox, PQRetentionRecipient) or inbox.transport_magic != MAGIC:
                raise Rejected('INVALID_DELIVERY_PROTOCOL')
            context = r.validate_context(inbox.context)
            if (context['receiver_cert'] != certificate_fingerprint(certfile)
                    or context['receiver_key'] != public(signer)):
                raise Rejected('WRONG_RECIPIENT_IDENTITY')
            sender_pin = context['sender_cert']
            pinned_route = encode(context)
            pinned_type = type(inbox)
        finally:
            inbox.close()

        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                deadline = time.monotonic() + 5
                try:
                    self.request.settimeout(remaining(deadline))
                    with outer.tls.wrap_socket(self.request, server_side=True) as channel:
                        peer = hashlib.sha256(channel.getpeercert(binary_form=True)).digest()
                        if peer != sender_pin:
                            raise Rejected('UNAUTHORIZED_GATEWAY')
                        request = recv_packet(channel, deadline)
                        worker = recipient_factory()
                        try:
                            if (type(worker) is not pinned_type or worker.transport_magic != MAGIC
                                    or encode(worker.context) != pinned_route):
                                raise Rejected('WRONG_RECIPIENT_IDENTITY')
                            reply = worker.accept(request, peer, signer, outer.fault)
                        finally:
                            worker.close()
                        outer.fault('before_pq_delivery_reply_send')
                        send_packet(channel, reply, deadline)
                except (OSError, Rejected):
                    # A disconnect gives no evidence of whether the write committed.
                    return

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            pass

        self.server = Server(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]

    def __enter__(self):
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={'poll_interval': 0.05}, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class PQDeliveryClient:
    def __init__(self, *, port, cafile, certfile, keyfile, context, timeout=5):
        if (type(port) is not int or not 1 <= port <= 65535 or
                type(timeout) not in (int, float) or not 0 < timeout <= 30):
            raise ValueError('invalid endpoint')
        self.port, self.timeout = port, timeout
        self._route = encode(r.validate_context(context))
        if certificate_fingerprint(certfile) != context['sender_cert']:
            raise Rejected('WRONG_GATEWAY_IDENTITY')
        self.tls = tls_context(cafile, certfile, keyfile)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.last_tls_version = None

    def exchange(self, request):
        self.last_tls_version = None
        context = decode(self._route)
        verify_reply = _response_parser(request, context)
        deadline = time.monotonic() + self.timeout
        with socket.create_connection(('127.0.0.1', self.port), timeout=remaining(deadline)) as sock:
            sock.settimeout(remaining(deadline))
            with self.tls.wrap_socket(sock, server_hostname='localhost') as channel:
                self.last_tls_version = channel.version()
                if hashlib.sha256(channel.getpeercert(binary_form=True)).digest() != context['receiver_cert']:
                    raise Rejected('WRONG_RECIPIENT_IDENTITY')
                send_packet(channel, request, deadline)
                reply = recv_packet(channel, deadline)
        verify_reply(reply, request, context)
        return reply
