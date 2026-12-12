# Cloudflare — how they approach product development and design

*Deep dive #9 of 10 (see COMPANIES.md). Sources fetched 2026-12-12 from
blog.cloudflare.com (primary; quiche post full-text fetched second pass —
sans-io/minimal-API/interop passages verified verbatim):
"Enjoy a slice of QUIC, and Rust!" (quiche, 2019), "Async QUIC and
HTTP/3 made easy" (tokio-quiche, 2025), "Getting Cloudflare Tunnels to
connect… with QUIC" (2021, packet-level debugging narrative). Internal
design-doc mechanics were not fetched and are not asserted.*

## 1. Sans-IO architecture as the core design move

Cloudflare's QUIC library quiche was "developed as a sans-io library,
meaning that it implements the state machine required to handle the
QUIC transport protocol while not making any assumptions about how its
user intends to perform IO" (tokio-quiche post, fetched). The core is a
pure state machine: packets in, packets/timers out; sockets, event
loops, and runtimes belong to the integrator. Design consequences Cloudflare
states explicitly:

- The same core integrates into an NGINX fork, cURL, Rust clients/servers
  — reuse across radically different hosts without core changes.
- Integration cost moves to the edge (the integrator writes the IO glue),
  which is why the follow-up tokio-quiche exists: battle-tested async
  integration so others don't each pay the sans-io integration tax.
- Actor-model async-ification: internal-state exclusivity + message
  passing maps naturally onto actors (IO loop actor, per-connection
  workers, DCID packet router) — concurrency shape follows the state
  machine's shape, not the runtime's defaults.

## 2. Minimal, assumptive-free APIs

Quiche's guiding principle (2019 post): "exposing most of the QUIC
complexity to applications through a minimal and intuitive API, but
without making too many assumptions about the application itself, in
order to allow us to reuse the same library in different contexts."
Crypto choices follow the same rule: BoringSSL for TLS handshake
(no record-layer duplication), ring for packet protection — each chosen
for API fit (safe Rust surface, QUIC-specific header-protection
primitives added upstream and released).

## 3. Battle-test internally, then open-source the hard part

tokio-quiche (2025): years of internal production use first ("already
able to interoperate… handle millions of HTTP/3 requests per second"),
then open-sourced to lower industry-wide integration cost — explicitly
because "Cloudflare alone embracing HTTP/3 is not of much use if others
don't also adopt it." Same pattern as quiche (2019): interop-tested
against other implementations from the first months, with the honest
caveat that APIs will break as deployment experience grows. Openness is
an adoption mechanism and a correctness mechanism (external
implementations as oracles), not just licensing.

## 4. Standards participation as design input

Cloudflare's QUIC work runs hand-in-hand with the IETF process:
"writing and iterating upon the documents that describe the protocols
themselves. Then, there's implementing, deploying and testing
libraries, clients and/or servers. These aspects operate hand in hand"
("A Last Call for QUIC", fetched excerpt). Deployment feedback (middlebox
behavior, UDP routing quirks) flows back into both the implementation
and the standard — design is a loop between documents, code, and the
live network, not a waterfall.

## 5. Radical technical transparency (postmortem-grade writing)

The Tunnels/QUIC debugging post is the style exemplar: symptom →
hypothesis → tcpdump/strace evidence → kernel-heuristic root cause →
upstream library bug (IPPROTO_TCP vs IPPROTO_IPV4) → typesafe fix
submitted upstream. Failure narratives are published at packet level,
with wrong turns included. The design value: future engineers (theirs
and the industry's) inherit the fault corpus, not just the happy path.

## 6. End-to-end pipeline (extracted)

1. Specify the state machine sans-IO; fix the minimal assumptive-free API.
2. Integrate behind existing stacks (NGINX/C) without core changes.
3. Interoperate early against independent implementations.
4. Battle-test internally at production scale; fix upstream primitives
   (ring header protection) and contribute them back.
5. Open-source once internal proof exists; lower others' integration
   cost with the async/composed layer.
6. Feed deployment reality back into the standard and the next release.

## 7. Transferable invariants contributed (→ INVARIANTS.md)

- **CF1 Sans-IO separation.** Pure state-machine cores; IO/host concerns
  live at integration edges. Testability and reuse follow.
- **CF2 Minimal assumptive APIs.** Expose complexity; assume nothing
  about the application beyond the contract.
- **CF3 Battle-test, then open-source.** Internal production proof
  precedes external release; openness recruits implementers as oracles.
- **CF4 Standards-from-deployment.** Documents, implementations, and
  live deployment iterate together; expect API breaks while learning.
- **CF5 Publish the debugging trail.** Packet-level failure narratives
  (including wrong turns) are durable design assets.

*Unverified this pass: Cloudflare internal design-doc/RFC mechanics,
Workers/Durable Objects design processes beyond the snippets fetched.*
