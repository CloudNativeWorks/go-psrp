"""CredSSP acceptor used by the interop test (needs pyspnego).

Reads hex tokens on stdin, answers each with a hex token ("-" for none).
When the context is complete it prints "creds DOMAIN|USER|PASSWORD"; then
each further line is a client-wrapped message, answered with its
plaintext and the server's own wrap of b"pong".
"""
import sys
import spnego

ctx = spnego.server(protocol="credssp")
while not ctx.complete:
    out = ctx.step(bytes.fromhex(sys.stdin.readline().strip()))
    print(out.hex() if out else "-", flush=True)
c = ctx.get_extra_info("client_credential")
print("creds %s|%s|%s" % (c.domain_name, c.username, c.password), flush=True)
for line in sys.stdin:
    print(ctx.unwrap(bytes.fromhex(line.strip())).data.hex(), flush=True)
    print(ctx.wrap(b"pong").data.hex(), flush=True)
