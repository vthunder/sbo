# Proposal: Typed keys, the DNSSEC bar, and attester evidence (SBO v0.6)

Status: **Applied** to the normative specs on the `v2` branch (2026-12-07),
with one addition found while implementing: the Genesis Specification's
"Anchors for the opener" (a Mode B genesis is judged by the verifier's
a-priori anchors, since no `/sys/trust/*` object exists yet).
Design and decisions: browserid-ng
`docs/plans/2026-12-06-key-agility-and-attester-design-sketch.md`.
Protocol side: browserid-ng `docs/specs/browserid-ng-protocol-v2-patch.md`
(cited below as "browserid v2").

## Summary

- Ed25519 is removed. Keys and signatures are typed and variable-length.
- DNSSEC evidence is accepted from two anchors: the real DNS root when the
  chain meets an algorithm bar, and the attester otherwise.
- Evidence carries the issuer's keys, because DNS now holds key hashes.
- A real proof on chain blocks attester proofs for that domain until it
  expires.
- This is a new wire version, 0.6. Repositories start from a new genesis.
  No v0.5 message is valid.

## Flows

### 1. A user writes

1. The access key signs the envelope, as today. It is an RSA key from a
   browser or an ML-DSA key from an agent.
2. `Auth-Cert` carries the four-object presentation, as today.
3. Evidence for each issuer is inline, referenced, or read from
   `/sys/dnssec/<issuer>`, as today. It is now a `dnssec.v2` payload: a chain
   plus the issuer's keys.
4. The verifier validates each chain at the inclusion time against the
   anchor it names, checks each issuer key's hash against the proven record,
   and verifies the presentation with those keys.

### 2. Anyone refreshes `/sys/dnssec/<domain>`

As today: a self-authorizing write by any signer. The payload is usually an
attester proof, fetched from the attester. It is valid for at most 7 days, so
the slot is refreshed at least that often.

### 3. A domain's real DNSSEC reaches the bar

Anyone posts the real proof to `/sys/dnssec/<domain>`. From then until its
RRSIG expiration, attester evidence for that domain is invalid, inline or
referenced. Posting a fresh real proof extends this. When it expires
unrenewed, attester evidence is valid again.

### 4. Governance rotates an anchor or changes the bar

A governed write to `/sys/trust/attester` or `/sys/trust/dnssec-bar` adds a
dated entry. Evidence is always judged by the entries in force at its
inclusion time, so replay is deterministic.

## Wire Format Specification

**Version.** `SBO-Version: 0.6`. A v0.6 parser rejects `0.5`.

**Signature algorithms.** Replace the table:

| Identifier | Status | Scheme | Key size | Signature size |
|---|---|---|---|---|
| `mldsa44` | **REQUIRED** | ML-DSA-44 (FIPS 204), pure, empty context | 1312 bytes | 2420 bytes |
| `rsa3072-pss-sha256` | **REQUIRED** | RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt, 3072-bit modulus, exponent 65537 | 384 bytes (modulus, big-endian) | 384 bytes |
| `secp256k1` | Reserved | unchanged | | |

`ed25519` is removed and is an unknown prefix (Validation Rule 11).

**Encoding.** `Public-Key` is `<identifier>:<hex>`. `Signature` is bare hex;
its algorithm is the `Public-Key` identifier. Both MUST have exactly the
length their algorithm fixes (Rule 10). An RSA modulus that is not exactly
3072 bits is invalid.

**Same key as browserid.** A key `<identifier>:<hex>` here and the browserid
typed key `<identifier>:<base64url>` are the same key when the identifier and
the bytes are equal. A **key hash** is always computed over the base64url
form (browserid v2 §2).

**Size bounds.** `MAX_HEADER_BLOCK_BYTES` rises from 64 KiB to 128 KiB. A
header block can now hold a presentation (about 18 KiB with ML-DSA keys), two
inline evidence payloads (about 11 KiB each), and the envelope key and
signature (about 7.5 KiB in hex). These figures are estimates.

## Identity and Genesis Specifications

- `public_key` in `identity.v1` and `domain.v1` is `<identifier>:<hex>` with
  either required algorithm. The JWT's `alg` is the browserid v2 §2 value for
  that algorithm, and a verifier checks it against `public_key`; it never
  selects by it. The signature length is the algorithm's.
- `domain.v1` self-certification: "the provider key equals `public_key`"
  becomes "the key hash of `public_key` is in the proven `_browserid` record".
  Such a key is an issuer key, so it MUST be `mldsa44`.
- Genesis examples use `mldsa44:` keys. Mode B is otherwise unchanged.
- Trust configuration (checkpoint authority, attestor pins) uses the same
  key strings.

## Authorization Specification

### On-Chain Trust Anchors

Add two objects beside `/sys/trust/dns-root` and `/sys/trust/brokers`.

**Attester keys — `/sys/trust/attester` (`attester.v1`).** Same shape as
`dns-root.v1`: an ordered history of DNSKEYs with `key_tag`, `algorithm`
(18), `public_key`, `valid_from`, `valid_until`. An absent or unparseable
object pins no attester.

**The bar — `/sys/trust/dnssec-bar` (`dnssec-bar.v1`).**

```json
{ "history": [ { "algorithms": [18], "valid_from": 1798761600 } ] }
```

The entry with the latest `valid_from` at or before the inclusion time is in
force. An absent or unparseable object means no real chain qualifies.

Both are updated only by repository governance and SHOULD be present from
genesis.

### DNSSEC Evidence

**Payload (`dnssec.v2`).** Used for inline evidence and for evidence objects:

```json
{ "anchor": "dns-root", "chain": "<base64url>", "keys": ["mldsa44:<base64url>"] }
```

| Field | Meaning |
|---|---|
| `anchor` | `dns-root` or `attester`. |
| `chain` | The validation chain in DNS wire format, as in v0.5. |
| `keys` | The issuer's typed keys. One to four. |

`Auth-Evidence: inline:<base64url>` carries this payload. `dnssec.v1` is
removed.

**Validation at inclusion time `T`.** Evidence for `<domain>` is valid when
all of these hold:

1. The chain validates for `_browserid.<domain>` TXT against the named
   anchor's keys in force at `T`, and every RRSIG window contains `T`.
2. If `anchor` is `dns-root`: every DNSKEY, DS and RRSIG in the chain uses an
   algorithm in the bar in force at `T`.
3. If `anchor` is `attester`: the domain is not latched at `T` (below).
4. The TXT RRset holds exactly one `v=browserid2` record (browserid v2 §3).
5. Every entry of `keys` is a valid `mldsa44` typed key whose key hash is in
   that record.

The issuer's keys are the entries of `keys`.

**The latch.** A domain is latched at `T` when `/sys/dnssec/<domain>` holds
evidence with `anchor: dns-root` whose `_browserid` RRSIG expiration is at or
after `T`.

**Required DNSSEC algorithms.** Replace the table: verifiers MUST support
algorithm 18 (ML-DSA-44). Algorithms 8, 13 and 15 are no longer validated on
chain; a chain that uses them is below the bar. Only positive proofs are
used, as before.

### Verification Algorithm

- Step 3: `dnssec_validate` becomes the validation above and returns a key
  set. `pinned_root_ksk` is joined by the attester keys and the bar at `T`.
- Step 4: each IdP-signed cert verifies under the key in its issuer's set
  that its `kid` names. No such key ⇒ `UNAUTHORIZED`. The warrant and
  assertion verify under the typed key in their cert, with that key's
  algorithm.
- Envelope binding: the access cert's `public-key` and the envelope's
  `Public-Key` MUST be the same key (identifier and bytes).

## Attribution Specification

### Monotonic freshness

Replace the occupied-slot rule. A write to an occupied `/sys/dnssec/<domain>`
is valid only if its payload is valid evidence at its inclusion time and:

| Occupant | New payload | Additional condition |
|---|---|---|
| `dns-root` | `dns-root` | The v0.5 rule: RRSIG expiration not lower, DNSKEY set not older. |
| `attester` | `dns-root` | None. |
| `attester` | `attester` | RRSIG expiration not lower. |
| `dns-root` | `attester` | The occupant's RRSIG expiration is before the inclusion time. |

The last row is validation condition 3 restated: an attester proof cannot
displace a live real proof.

### Trust anchors

Add `/sys/trust/attester` and `/sys/trust/dnssec-bar` to the list.

## Unchanged

- The four-object presentation, the audience rule, scopes, the
  inclusion-time clock and the authoring instant.
- `/sys/trust/brokers` and the broker rule. No negative proofs on chain.
- Revocation status is still not evaluated on replay.
- Inline evidence is judged on its own window, not against the slot's
  freshness. An attester proof up to 7 days old can still be used inline
  after an issuer rotates a key.
- Avail's own transaction signatures.

## Not covered

- The Bridge Specification's `secp256k1` oracle keys (unimplemented).
- Conformance vectors and fuzz seeds, which are regenerated.
