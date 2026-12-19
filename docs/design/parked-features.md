# Parked features: flags merged switched off

Status: this note records, for each feature merged behind a default-off flag,
what it needs, what was decided and when it is next looked at. It holds flag
state and dates only. Recorded 2026-12-19. Reviewing a parked feature means
changing its Decision line, not deleting the entry.

## SCAN_DISPATCH_ENABLED

- Merged: 2026-06-29 (#460).
- State today: off. Switching it on today would do nothing: the dispatcher
  returns before any schedule row is claimed, first because no schedule
  database is bound and then at its `consumerBlocksDispatch` guard.
- Needs: four things.
  1. Something that calls `upsertSchedule` to enrol domains into the schedule.
  2. A queue consumer that accepts the dispatcher's message
     (`ScanQueueMessageSchema` requires `cycle_id` and `sub_tenant_id`, which the
     message lacks).
  3. Something that calls `markCompleted` when a scan finishes.
  4. A D1 database holding `scan_schedule`, bound as `SCAN_SCHEDULE_DB`. No
     deploy config in this repository binds it.
- Decision (2026-12-19): the remaining build is planned as its own piece of
  work; the flag stays off until then.
- Next review: when that plan is agreed.

## TENANT_ROUTING_MODE

- Merged: 2026-06-29 (#460).
- State today: off. Setting it changes nothing until the namespace is bound:
  a tenant's own `routing_mode` column wins and defaults to `convention`, the
  variable is only the fallback for a row with no recognised value, and
  `dispatch` mode without the namespace falls through to `convention`.
- Needs: a Workers for Platforms dispatch namespace, which is not provisioned.
- Decision (2026-12-19): parked.
- Next review: 2027-03-19.

## ANALYTICS_ROLLUP_INTERNAL

- Merged: 2026-06-29 (#460); wired to the internal door 2026-11-02.
- State today: off by default. Switching it on is an operator step in the
  private deploy config; update this line when it is on.
- Needs: the `mcp_access_rollup` table to exist in production.
- Decision (2026-12-19): switch on.

## ANALYTICS_ARCHIVE_ENABLED

- Merged: 2026-06-29 (#460).
- State today: off.
- Needs: a storage bucket bound as `MCP_ACCESS_LOG_ARCHIVE`, with a 12-month
  expiry rule, and two changes first.
  1. Erasure has to reach the archive. Archived rows keep the hashed and
     masked address, the key hash, the session hash and the scanned domain,
     and the erase route removes rows from `mcp_access_log` only.
  2. The archive loop needs a limit on pages per run. It has none, and the
     size of the first run's backlog has not been measured.
- Decision (2026-12-19): fix those two, then switch on.
- Next review: when both fixes have landed.

## PROFILE_ACCUMULATOR_SHARDING

- Merged: 2026-06-20 (#428).
- State today: off.
- Needs: a throughput reason to shard, per its own design note
  (`profile-accumulator-sharding.md`); none is recorded today.
- Decision (2026-12-19): parked.
- Next review: 2027-03-19.

## ENFORCE_CONTRACT_FLAG_GATE

- Merged: 2026-07-16 (#522).
- State today: off.
- Needs: the website to emit the `contractFlag` claim, as the comment above
  `CONTRACT_FLAGGED_TOOLS` in `src/lib/config.ts` says. Nothing in this
  repository issues a token carrying that claim, and the internal door always
  passes it as false, so switching the gate on first would refuse every caller
  outside the owner tier on the flagged tools.
- Decision (2026-12-19): parked.
- Next review: 2027-03-19.

## Accepted practice

These figures come from an audit run on 2026-12-19 that is not stored in this
repository.

- 2026-12-19, multi-change merges: about half of changed lines arrived in 34
  multi-commit merges, each built within hours and followed by small fixes.
  Accepted practice.
- 2026-12-19, later verification sweeps: 169 of 184 source-changing merges
  carried a test; sweeps add checking on top. Accepted practice.
