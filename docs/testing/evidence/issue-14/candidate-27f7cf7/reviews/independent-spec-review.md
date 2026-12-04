# Independent specification review

## Review binding

- Base: `27f7cf758db3fca7a03f7494d4d166fe1d92c150`
- Reviewed implementation revision: `eb5869ca5a2dc78a57f7924d50ffecf7296a0762`
- Reviewed source and fixture diff SHA-256: `35dfa577c7532629051a49d5a946d99e06847ce244e3fefb831b455108cc7108`
- Reviewer: Bulbasaur, specification axis
- Method: read-only review in a separate agent context

## Findings and dispositions

1. **TAC-D5 remains `UNVERIFIED`.** The specification requires process loss and disconnection at each durable transition. The recorded child-process exit covers manifest synchronization; injected interruption at other checkpoints does not prove real process loss or disconnection. The reconciliation keeps the gate open.
2. **Apex remains open.** The four-target contract still requires current direct production qualification on Apex. The preflight found only the preserved F486 fixture, below the 4 GiB logical output minimum. No fresh Apex write was claimed.
3. **Debug failure hook.** A downstream debug build can call the doc-hidden public method. It has no CLI control and is absent from the release configuration. The reviewer treated this as a disclosed caveat, not a shipping-interface violation.
4. **Other inspected corrections.** The retained results preserve `attribute_read_failed` through human, JSON, JSONL, and restarted-history reporting. The Skip test checks namespace identity with the shared lock namespace present. The three removed executable copies match preserved copies by blob identity.

The reviewer did not run tests or inspect GitHub PR and issue state. The current-candidate Mac alias and writer evidence was collected afterward and is recorded in the [native evidence manifest](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/native-macos-small/manifest.json). This review made no source-change recommendation.
