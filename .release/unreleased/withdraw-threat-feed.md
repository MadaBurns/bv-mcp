---
ref: withdraw-threat-feed
title: Withdraw the realtime threat feed from the public tool list
bump: patch
plugins: []
---

### Removed

- `check_realtime_threat_feed` is no longer listed or callable on the public endpoint, because the recon backend does not serve its lookup route. A public call by name gets the unknown-tool answer. The internal path still runs it, and a failed lookup there is now marked partial and is not cached.
- `cymru_asn`, `check_fast_flux` and `check_lookalikes` no longer attempt the same lookup for extra threat-intelligence findings. Their own measurements are unchanged.
