---
license: CC-BY-4.0
---

> This work is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

# SBO Indexer and Client Specification

**Part of SBO Protocol v0.6**

## Status
Draft

## Changelog

- **v0.5 (2026-11, audit)**: Documents that the reference indexer serves no completeness proof for listings (S17) and what a client must do meanwhile. New §Hostile-indexer threats: proof containers and verifiers are a security boundary; checked length arithmetic (W3-6, W3-9), proof-shape validation before indexing (W3-8), total verifiers. Client Conformance item 2 names the device presentation and the authoring-instant exception.

## Abstract

This specification defines the **read side** of SBO: how clients derive trustworthy state, and how they use **indexers** — off-chain services that provide feeds, search, reputation scoring, and other derived views — **without trusting them**.

It is deliberately thin. SBO's design holds that derived views are an **open, competing market**: how an indexer ranks a feed, scores reputation, or orders search results is **not specified** and must not be, or the protocol would re-absorb the subjective, expressive logic it has kept off chain at every layer. What *is* specified is the narrow, interoperable core: the indexer **trust model** (untrusted, outputs verifiable against on-chain state), the **verifiable query** interaction, and **client conformance** (how any correct client computes canonical state). Algorithms are out of scope by design; verifiability is in scope.

## The Trust Model

An indexer is an **acceleration, never an authority**. It exists because replaying the whole chain to answer "all posts in this space" or "this subject's attestations" is expensive, and because useful views (ranking, search, reputation) require computation no validator performs. But an indexer's output is only ever a **claim**, which a client checks against on-chain state.

- **Canonical state is client-derived.** The source of truth is the ordered DA layer replayed under SBO validity (see [Validity Layers](./SBO%20Specification.md#validity-layers)); a client never substitutes an indexer's word for it.
- **Indexer outputs are verifiable, not trusted.** An indexer returns data together with **State Commitment proofs** (see the [State Commitment Specification](./SBO%20State%20Commitment%20Specification.md)); the client verifies the proofs against a state root it independently trusts. A lying or buggy indexer is caught, not believed.
- **Indexers are interchangeable and plural.** Because outputs are verifiable and the market is open, a client may use several indexers, cross-check them, or fall back to direct replay. No indexer is privileged by the protocol.

## Verifiable Queries

A verifiable query response carries three things: **results**, **proofs**, and the **state root** they are relative to.

```
results:     the objects (or object references) the query selected
state_root:  the State Commitment root the results are proven against
block:       the block at which state_root holds
proofs:      State Commitment proofs binding each result (and, for completeness, the queried subtree) to state_root
```

A client accepts the response only after:

1. **Authenticity** — each result verifies against `state_root` via a State Commitment **inclusion proof** (the embedded object bytes hash to the proven `object_hash`); see the [verification algorithm](./SBO%20State%20Commitment%20Specification.md#verification-algorithm).
2. **Freshness** — `state_root` is one the client **independently trusts**: it equals the root the client itself computed at `block`, or a [checkpoint](./SBO%20State%20Commitment%20Specification.md#checkpoints) the client accepts. A stale or forged root is rejected here.
3. **Validity** — the client applies SBO validity to the returned objects (signatures, attribution, policy); an indexer cannot launder an invalid object by serving it.

### Confirmed state only

Verifiable queries answer over **confirmed** state (see [Confirmed vs Tip](./SBO%20Content%20Specification.md#confirmed-vs-tip)): only writes that are durable on the DA layer appear in a State Commitment root and can be proven. The optimistic **tip** — locally-authored, not-yet-durable writes — is the client's own overlay and is never served by an indexer as proven state. So indexer results are inherently "as of `block`," and the client composes its own tip on top.

### Completeness and read-censorship resistance

Objective enumerations are **completeness-verifiable**: a **subtree proof** (see the [State Commitment Specification](./SBO%20State%20Commitment%20Specification.md#subtree-proof)) proves the *full* membership of a path prefix at `state_root`, so a client can confirm an indexer omitted nothing under, e.g., `/spaces/general/`. This is the read-side analogue of the censorship-resistance the DA layer gives writes: an indexer cannot silently hide an object that exists on chain.

### Completeness proofs are not served

**Gap (2026-11 audit, S17).** The reference indexer (`sbo-daemon`'s HTTP surface) serves an inclusion proof for a single object (`GET /v1/object?proof=1`, SBOQ format) but **no completeness proof for a listing**: `GET /v1/list` returns objects and no subtree proof. A client reading a listing from the reference indexer today therefore has authenticity per item (if it fetches each item's proof) but **no protection against omission**, objective query or not; it is trusting the indexer for completeness exactly as the trust model says it must not. Until subtree proofs are served, a client that needs completeness MUST obtain it another way: replay the chain itself, enumerate from a snapshot it has verified against a trusted root, or cross-check several indexers (which detects, but does not prove, omission). Indexer implementations SHOULD serve a subtree proof with every enumeration response, and a client SHOULD refuse to treat an unproven enumeration as complete. This section is removed when the reference indexer serves them.

This guarantee is **inherently limited to objective queries.** A *subjective* view — a ranked feed, a relevance-ordered search, a reputation leaderboard — selects and orders by criteria no proof can capture, so an indexer **can** omit or down-rank an item undetectably. That is the nature of an open algorithm market, not a defect. The defenses are structural, not cryptographic: use multiple competing indexers, cross-check, or fall back to the objective enumeration the subtree proof *can* verify. A client SHOULD treat any ranked/filtered result as advisory and retain the ability to enumerate the underlying objective set.

## Query Categories (non-normative)

The following are typical indexer products. None is standardized; they illustrate the market the protocol enables.

| Category | Example | Verifiable? |
|----------|---------|-------------|
| Reverse index | subject → attestations about it; target → reactions on it (which the issuer-namespace and author-namespace storage layouts do not provide directly) | inclusion-verifiable per item; completeness only via full enumeration |
| Enumeration | all posts in a space, all members of a community | completeness-verifiable (subtree proof) |
| Aggregation | reaction counts, vote scores, reputation from a vouch graph | not verifiable as a *number*; the inputs are individually verifiable |
| Ranking / feed | "top posts," a personalized timeline | not completeness-verifiable (subjective) |
| Search | full-text or semantic search | not completeness-verifiable (subjective) |

In every case the **inputs** (individual attestations, reactions, posts) are verifiable on chain; only the **derived view** is subjective. This is the same boundary held in the [Attestation](./SBO%20Attestation%20Specification.md#indexing-and-off-chain-scoring) and [Content](./SBO%20Content%20Specification.md#reactionv1) specifications: raw facts on chain, aggregate views off chain.

## Bootstrap and Fast-Sync

A conforming client MUST be able to reach canonical state by replay (§Client Conformance), but it MAY reach a recent height faster by bootstrapping from a **checkpoint + snapshot** and then tail-replaying, at a trust level of its choosing. The paths, weakest-replay-effort to strongest-trust:

1. **Replay from genesis** — no checkpoint; maximum assurance; slowest.
2. **Checkpoint + snapshot** — download the [snapshot](./SBO%20State%20Commitment%20Specification.md#snapshots) at a checkpoint height, reconstruct the trie, and require the root to equal the on-chain checkpoint's `state_root`; then tail-replay from `h+1`. The client inherits the checkpoint's trust:
   - **authority signature** (trust the publisher),
   - **[checkpoint attestations](./SBO%20State%20Commitment%20Specification.md#checkpoint-attestations)** from a client-chosen trusted set (web of trust; no fixed committee),
   - **ZK proof** (trustless).

A client discovers what is available via a node's [sync-point manifest](./SBO%20State%20Commitment%20Specification.md#sync-point-discovery) (reached through the `_sbo` record's `node`/`checkpoint` URL) and picks the highest block whose trust it can satisfy. In every case the artifacts are **verified, not trusted**: a forged snapshot fails the root check, a forged root fails the client's chosen trust mechanism, and the tail is replayed under full SBO validity. This is the same principle as [Verifiable Queries](#verifiable-queries) — acceleration, never authority — applied to initial sync rather than a single query.

## Client Conformance

A conforming client computes canonical state deterministically and never delegates that computation. It MUST:

1. **Replay deterministically.** Apply DA blocks in order under SBO validity; given the same chain, all conforming clients reach the same canonical state.
2. **Verify attribution at inclusion time.** Check each write's `Auth-Cert` device presentation and DNSSEC evidence to the **pinned DNS root KSK**, valid at the write's block inclusion time — with the one exception that the presentation's assertion is judged at the HLC-bounded authoring instant (see the [Authorization Specification](./SBO%20Authorization%20Specification.md#the-authoring-instant-assertion-only)). Honor the pinned trust anchors (`/sys/trust/dns-root`, `/sys/trust/brokers`; see the [Genesis Specification](./SBO%20Genesis%20Specification.md)).
3. **Evaluate policy deterministically**, including attestation-defined roles and `attested`/`not_attested` conditions resolved at inclusion time (see the [Policy Specification](./SBO%20Policy%20Specification.md#attestation-defined-roles)).
4. **Resolve references with bounded hops.** Owner/name resolution and attestation in-force checks follow the Identity and Attestation rules, enforcing hop limits; an unresolved owner yields an unauthorized (disregarded) write.
5. **Distinguish tip from confirmed** per the Content Specification, and surface which view a result reflects.
6. **Verify, not trust, indexers.** Treat every indexer response as a claim to be checked against an independently trusted state root, per [Verifiable Queries](#verifiable-queries).

A client MAY rely on checkpoints and indexers for **performance** (to avoid full replay), but only insofar as it can verify their outputs; correctness never rests on an unverified third party.

## Out of Scope (the open market)

The following are **intentionally unspecified** and left to competing implementations:

- ranking, feed curation, and personalization algorithms;
- reputation and trust-graph scoring (weights, decay, path-finding);
- search indexing and relevance;
- recommendation and discovery;
- indexer discovery, transport, and API shape beyond the verifiable-response contract above.

Standardizing any of these would pull subjective, expressive computation back into the protocol — precisely the line (Fork D) the suite has held from policy through content. Their absence from this spec is a design choice, not an omission.

## Reference Architecture (non-normative)

A complete deployment typically comprises:

- a **local-first sync engine** (the `sbo-daemon` lineage) that replays the DA layer, maintains canonical confirmed state and the local tip, queues and batches optimistic writes, verifies attribution and policy, and projects state onto the local filesystem;
- one or more **indexers** offering the views above over verifiable queries;
- a **reference client** (e.g. a community application) wiring **browserid** authentication to SBO reads and writes.

These are implementations of the specifications, not additional protocol, and are described here only to situate the conformance requirements.

## Security Considerations

- **A malicious indexer cannot forge or launder state** — inclusion proofs and client-side validity checks catch fabricated or invalid objects, and a forged state root fails the freshness check against the client's own root or a trusted checkpoint.
- **A malicious indexer can selectively omit from subjective views.** Ranked and filtered results are not completeness-verifiable; mitigate by cross-checking indexers and retaining the objective enumeration path (subtree proofs). Until the reference indexer serves subtree proofs, it can omit from **objective** enumerations too (see [Completeness proofs are not served](#completeness-proofs-are-not-served)).

### Hostile-indexer threats

Everything an indexer returns — object bytes, proofs, manifests, snapshots, checkpoint lists — is **attacker-controlled input** to the client (threat model adversary A3), and a plain-HTTP indexer makes any on-path party that attacker. A client's proof parsers and verifiers are therefore a security boundary in their own right: a bug that lets a malformed proof crash or hang the client is a denial of service any indexer, or anyone between the client and an indexer, can trigger at will. The 2026-11 audit found two of these in the reference client, both fuzz-discovered, and the requirements below are what a conforming client MUST meet so that they cannot recur:

1. **Length arithmetic in proof containers is checked and bounded.** The SBOQ inclusion-proof container (served for `?proof=1`) and the SBOP proof container carry length headers (`Object-Length`, `Receipt-Length`). A client MUST parse them as canonical integers, MUST bound them by the container size and by a protocol maximum (the Wire Format `MAX_MESSAGE_BYTES` is a suitable bound for an embedded object), and MUST compute every offset with checked arithmetic. `obj_start + Object-Length` wrapping past a bounds check into a slice panic (W3-6), or `(Receipt-Length + 2) / 3 * 4` overflowing, is a client crash on one HTTP response. A container with no blank-line terminator (W3-9) is a rejection, not an out-of-bounds read.
2. **Proof shape is validated before it is indexed.** A non-existence proof for a missing top-level object legitimately arrives with its first step's `segment` as `null`, which some encoders turn into an **empty path-segment list**; a verifier that indexes `path_segments[idx]` without checking `idx < len` panics (W3-8). A verifier MUST treat every proof as possibly inconsistent with the path it claims to prove: step count versus segment count, `null` segments only where the format allows them, sibling maps that are well-formed JSON objects with hash-shaped values, and the object bytes (when embedded) hashing to the claimed `object_hash` — and MUST reject rather than index on any mismatch. The same holds for subtree proofs (nested maps of bounded depth) and for checkpoint and manifest documents.
3. **Verifiers are total functions.** For any byte string, a proof parser or verifier returns `Ok(verified)` or `Err(reason)`; it never panics, never allocates in proportion to a declared length before validating it, and never loops in proportion to anything but the input size. Fuzzing the parsers (`proof_parse`, `trie_proof`) is the acceptance test.
4. **A verified proof is still only a claim about a root.** Passing the checks above establishes that the proof is consistent with `state_root`; whether `state_root` is one the client trusts is the separate [freshness](#verifiable-queries) check, and an indexer that serves a consistent proof against a root of its own invention has proven nothing.
5. **Transport does not help.** TLS to an indexer authenticates the indexer, not its honesty; the rules above apply to a trusted operator's indexer as much as to a stranger's, because an indexer is an acceleration, never an authority.
- **Checkpoint trust is inherited, not created here.** A client that accepts a checkpoint root to avoid replay inherits that checkpoint's trust model (ZK proof, committee, optimistic, or trusted indexer; see the State Commitment Specification). Maximum assurance comes from independent replay.
- **Tip is untrusted and local.** Decisions with security weight (acting on a moderation or membership state) should read confirmed, proven state — not the optimistic tip. The one exception is a tip write a node has **preconfirmed** (below), and only to the extent the reader accepts that node's promise.

### Preconfirmations (non-normative: what the reference daemon offers)

A node that accepts a write at `POST /v1/submit` has validated it against confirmed state plus its pending writes, and serves it at once as tip (`confirmed: false`). When the node has a key (`[node] key_file`), it answers with a **preconfirmation**: its signed promise that the writes, named by object hash, will be in a final block by `land_by`. The reference daemon keeps every accepted write on disk until its batch is final, so the promise survives a restart, and answers `GET /v1/submission?hash=` with `queued`, `submitted` or `landed` (and the block).

What a preconfirmation is and is not:

- **It is not a sequencer.** Replay is unchanged: every client still decides every write from the bytes, and anyone may still post to the DA layer directly. The promise can be lost to a conflicting write that reaches the record another way first (for a single-writer path, there is none to lose to), or broken by the node failing to land the write.
- **It is accountable.** The signed text names the repository, the hashes, the confirmed block the writes were checked against, and `land_by`. A preconfirmation whose writes are not on the record by `land_by` is a broken promise anyone can show from the signature and the record.
- **Readers choose.** An application may act on a preconfirmed tip write from a node it trusts (deals, messages, payments that can be undone), and still wait for confirmed state where it cannot afford the node to be wrong.

The signed bytes are lines of text, one `hash:` line per write in order:

```text
sbo-preconfirmation-v1
repo: <the repository's URI>
checked-at: <block>
issued-at: <UNIX seconds>
land-by: <UNIX seconds>
node: <the node's name, or empty>
hash: <hex object hash>
```

## Privacy Considerations

- Indexers see query patterns; a client's reads (what it asks for, follows, or searches) are exposed to whatever indexer it queries. Privacy-sensitive clients should self-host an indexer or replay directly.
- All indexed content is already public on chain (on-chain and batched tiers); indexers add no exposure to the data itself, only to access patterns.

## References

- [SBO Specification](./SBO%20Specification.md) — validity layers, canonical state
- [SBO State Commitment Specification](./SBO%20State%20Commitment%20Specification.md) — inclusion, subtree, non-existence proofs; checkpoints
- [SBO Content Specification](./SBO%20Content%20Specification.md) — confirmed vs tip
- [SBO Authorization Specification](./SBO%20Authorization%20Specification.md) — inclusion-time attribution, pinned anchors
- [SBO Policy Specification](./SBO%20Policy%20Specification.md) — deterministic evaluation, attestation-defined roles
- [SBO Attestation Specification](./SBO%20Attestation%20Specification.md) — off-chain scoring boundary
