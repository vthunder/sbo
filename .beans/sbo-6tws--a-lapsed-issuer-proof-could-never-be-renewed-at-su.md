---
# sbo-6tws
title: A lapsed issuer proof could never be renewed at submit
status: completed
type: bug
created_at: 2026-12-15T20:16:56Z
updated_at: 2026-12-15T20:16:56Z
---

A managed agent's write needs /sys/dnssec/browserid.me (the registry). That proof lapsed 2026-12-14 17:04 UTC. /v1/submit built a refresh and put it ahead of the write, but the write's attribution read /sys/dnssec through the read merge, which keeps a confirmed copy with no HLC over a pending one; refreshes carry no HLC, so the write was checked against the lapsed copy and refused, and the batch (refresh included) was dropped. Every managed-agent write on 506 failed with 'signer carries no valid attribution'.

## Summary of Changes

StateView::pending_replacement: the pending write the record will admit in place of the confirmed value (same creator; HLC order when both are timed, else the later write, as lww_admits). fetch_evidence_object reads it first, so evidence lookups at submit see the refresh that lands ahead of the write; replay reads the same proof. The read merge's missing-HLC rule (audit Q25/D17) is unchanged. Test: pending_replacement_follows_what_the_record_will_admit.
