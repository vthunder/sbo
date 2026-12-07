---
# sbo-5exx
title: 'Daemon''s evidence refresh was refused: no attributed write could land'
status: completed
type: bug
priority: critical
created_at: 2026-12-07T11:10:39Z
updated_at: 2026-12-07T12:15:43Z
---

Found 2026-12-07 on a local chain, posting as an agent issued by the v2 rehearsal broker. Present on main too (since sbo-yd72, the no-signer-fallback rule); production has not hit it because mingo pins an sbo revision from before that rule.

/v1/submit posts a /sys/dnssec/<issuer> refresh ahead of a client's write, signed by a throwaway key with no Owner. validate_message refused it ('no owner'), so the whole submit failed with 400 whenever the on-chain evidence was stale or absent. On a fresh genesis that is every email-rooted write. The existing tests registered a name for the refreshing key, so they never exercised the daemon's real write.

## Summary of Changes

- validate.rs: an unowned Post to /sys/dnssec/<domain> is self-certifying. Its owner is the domain. It is admitted only if the payload is valid evidence for that domain and the inclusion time is inside its RRSIG window. Policy and the freshness (rollback) rule still apply.
- Test with the daemon's real refresh_wire: empty slot, refresh, rollback, garbage, wrong domain, expired, unpinned root, and an unowned write elsewhere (still refused).
- Identity spec: the exception is written down.
- Verified end to end on a local chain: evidence_refreshed [id.dsp.fyi], then the agent's object applied on replay.

## For review (Dan)

This relaxes an audit rule in validate.rs. Alternatives considered: give the node a named key (impossible on a domain-certified repo, see sbo-bu4o). Things to look at:
- The stored owner is the domain string. A `to: owner` grant on /sys/dnssec/** would treat a name equal to that string as owner; the shared policy fragment has no such grant.
- A named signer's evidence write is not checked against the window by this gate (only by the dnssec_proof restriction); not examined.

## Superseded 2026-12-07 (Dan): identities, not an exception

Dan: the throwaway key was a hack; give the daemon an identity and keep the owner rule simple. The /sys/dnssec exception above was reverted. In its place (commit 589e162):

- The daemon has a node key (`[node] key_file`). Its evidence refresh is signed by it and owned by the node's name. On a self-signed repo the node claims its name first; on a domain-certified repo the operator names it.
- New rule: a name claim certified by the repository's domain key for <name>@<domain> is valid (the genesis rule for sys, after genesis). Every domain-certified identity token is now verified where it is written.
- The dnssec_proof restriction checks the proof's window.
- Spec: Genesis, Setting up a repository.

Proven on local chains: pay-style (node self-claim, refresh, agent post) and mingo-style (operator-named sys-node and sys-checkpointer).
