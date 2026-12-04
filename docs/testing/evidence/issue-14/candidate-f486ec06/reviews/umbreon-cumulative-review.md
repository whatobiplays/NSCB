# Umbreon cumulative correction review

## 1. Review identity

| Property | Value |
| --- | --- |
| Reviewer | Independent read-only reviewer (assignment codename Umbreon; tool nickname Dalton) |
| Reviewed commit | `a084a888ad2495493ff8d55781b1f50c3a5e4cff` |
| Reviewed tree | `2297e4996fdd0cea1f453ce6727a089b0d79af44` |
| Comparison candidate | `685550488006d60d52bd0c71717eff2a80f627c9` |
| Scope | Source and test correction delta, PAC-D/TAC-D claims, native readback claims |
| Actions | Read-only. No edits, tests, builds, or GitHub actions. |

## 2. Findings and dispositions

### Receipt attribution and revocation

The two-writer regression uses separate destination parents and one shared trust store. It distinguishes one current-attempt issuance from a competing writer's active receipt and checks predecessor revision, admission, issue result, and confirmation in both journals. Separate tests cover definite stale-evidence rejection and unavailable confirmation. New-output and AlreadyUpToDate paths cover revocation after lookup and serialization through completion. The review found no confirmed behavior defect in these paths.

### Recovery accounting

`production_execution_preserves_unfinished_and_untrusted_journal_artifacts` exercises production `execute` with unfinished, malformed, unbound, and identity-mismatched journals. It checks retained artifacts, unchanged identities and bytes, an unchanged active receipt, failure without an outcome, and unknown aggregate retained bytes. Durable history across process restart remains untested.

### Archive outcomes and synchronization

The inspected tests distinguish attribute-only failures from integrity failures and verify that the required-sync failure cases do not issue a receipt. The attribute-only tests establish successful qualification only on the verified path. These are host tests; they do not establish native per-call synchronization behavior or power-loss durability.

### Skip and readback

The fresh-parent Skip test checks that namespace entries and identities remain unchanged and that no lock namespace is created. The reviewer identified two cases not covered by explicit host tests: Skip when a shared lock namespace already exists but the destination-specific marker does not, and a combined attribute-only failure followed by required-sync failure.

The reviewer did not inspect the independent readback implementation or the four native reports. That review item was left unchecked. During integration, the maintainer separately inspected the Python and PowerShell verifiers and validated all four reports: each matched the 4 GiB source hash, reconstructed ordered stream, two segment hashes, and 526-byte manifest. This verification is recorded in `acceptance-reconciliation.md` and the candidate qualification README.

## 3. Remaining gaps

Native negative FAT32 identification, alias and competing-writer matrices, cancellation and interruption boundaries, capacity exhaustion, short writes, readback-mismatch injection, process loss, disconnection, native synchronization tracing, durable history after restart, external-consumer visibility, and power-loss durability remain open. The four positive runs do not close those criteria.

The reviewer found no other defect in the checked source and test claims. The full PAC-D/TAC-D gate remains incomplete.
