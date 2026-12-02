"""NTLM acceptor used by the interop test (needs pyspnego).

Reads hex lines on stdin and answers hex lines on stdout:
  1. NEGOTIATE   -> CHALLENGE
  2. AUTHENTICATE -> "ok"
  3. client wrap (sig+sealed) -> server-unwrapped plaintext, then the server's
     own wrap of b"pong" (sig+sealed)
"""
import sys
import spnego

ctx = spnego.server(protocol="ntlm")
out = ctx.step(bytes.fromhex(sys.stdin.readline().strip()))
print(out.hex(), flush=True)
ctx.step(bytes.fromhex(sys.stdin.readline().strip()))
print("ok" if ctx.complete else "incomplete", flush=True)
for line in sys.stdin:
    data = bytes.fromhex(line.strip())
    print(ctx.unwrap(data).data.hex(), flush=True)
    print(ctx.wrap(b"pong").data.hex(), flush=True)
