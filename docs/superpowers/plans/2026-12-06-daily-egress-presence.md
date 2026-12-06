# Daily egress and presence implementation plan

> Implement inline with superpowers:executing-plans, using regression checks at each boundary.

Goal: Per-device and network daily egress totals for 90 days, with evidence-based online/offline/unknown status.
Architecture: Reuse traffic aggregator, router packet sensor, native sing-box connection events and passive gateway discovery. Keep policy routing unchanged. Preserve raw totals separately from application-byte egress measurements.
Spec: User-approved scope in this session: sing-box proxy, direct, WG, existing campus exits; 90-day retention and network summary. Presence uses recent traffic and gateway neighbor evidence, not lease existence.

- [x] Add classified daily history, atomic persistence, retention and restart/midnight baselines; test rollover, resets and unknown historical data.
- [x] Subscribe to native sing-box events (including completed short connections), classify actual selected exits, and deduplicate replays; use optional fallback with explicit collection status.
- [x] Capture router-direct traffic without inferring it by subtracting incompatible byte counters; retain WG kernel accounting.
- [x] Track passive presence evidence with timestamps, source freshness and unknown status; test stale leases, failed feeds and reassigned IPs.
- [x] Expose private/self/admin APIs, network aggregate and daily series without weakening access controls.
- [x] Extend existing device/traffic components with per-day egress and presence; browser-check mobile/desktop, empty and unavailable states.
- [x] Validate actual short transfer accounting, midnight/restart fixtures and persistent production integration; build ARM64, deploy with backup, then commit/push.

Review focus: crossed midnight sessions; replay after collector restart; unavailable sensors; DHCP reassignment/privacy MAC changes; application bytes versus kernel/router packet counters. Do not fabricate old category history.

Validation: race tests, desktop/mobile browser flow, real native gRPC-web short transfer and restart replay, exact 57-byte synthetic direct-WAN packet, production API/event/direct/presence checks passed. Published measurements begin at deployment, not retroactively.
