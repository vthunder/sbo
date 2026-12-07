---
# sbo-f5e3
title: 'Daemon refuses writes from hosted-domain identities: status list host is the delegated IdP, not the domain'
status: completed
type: bug
priority: high
created_at: 2026-12-07T19:54:15Z
updated_at: 2026-12-07T19:54:15Z
---

Found at the v2 cutover (2026-12-07). pay and judge were approved as +tag identities at sandmill.org, a domain hosted by idp.browserid.me (its DNSSEC-proven record: `v=browserid2; key=…; host=idp.browserid.me`). Their first chain write was refused:

    revocation: access cert status unavailable (fail-closed): access cert status uri host 'idp.browserid.me' is not the credential's authority 'sandmill.org'

Rule (crates/sbo-daemon/src/status.rs, audit W5-4 / D52): for IdP-issued certs the status URI host must BE the credential's authority, because the URI is attacker-authored. A domain that delegates its IdP with `host=` serves its status lists from that host, so no identity at a delegated domain can write. Not caused by v2.

## Proposed (smallest change; Dan to approve, it touches an audit rule)

Accept the status URI host when it is the authority OR the `host=` named in the authority's DNSSEC-proven record (on-chain evidence or the live proof the daemon already captures). The list signature is still checked against the authority's proven key and validate_status_host still applies, so the host stays pinned by DNSSEC rather than by the presentation.

## Todo

- [x] Dan approves the rule
- [x] Carry the proven host alongside the authority key (extract_provider_key…, AuthorityKey)
- [x] Test: delegated host accepted, any other host refused
- [x] Spec text
- [x] Release sbo, bump mingo's SBO_REV, deploy the daemon
- [x] pay and judge listings land on chain

## Decision 2026-12-07 (Dan)

Use the rule the verifier uses: once the proof shows whose keys speak for <domain>, <domain> vouches for <foo>@<domain>, wherever the signatures are served from. Implemented as the reference verifier's rule (browserid-verifier `uri_matches_issuer`): the list's host is the domain or the `host=` its DNSSEC-proven record names; the list is still verified under the domain's proven keys.

## Summary of Changes

status.rs: the authority's proven record host rides with its keys (authority_from_evidence); the submit gate accepts a list host that is the domain or that host (host_answers_for), as the reference verifier does. Released as sbo 7cf201d, deployed through mingo a457627. Verified in production: pay and judge (identities at sandmill.org, hosted by idp.browserid.me) posted their provider listings and the index shows providers=2 at block 4244716.
