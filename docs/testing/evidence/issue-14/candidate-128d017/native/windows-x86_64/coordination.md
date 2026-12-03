# Windows x86_64 native coordination

The ordinary qualification account ran the candidate 128d017 binary on G: with a 2 MiB source (`5647f05ec18958947d32874eeb788fa396a05d0bab7c1b71f112ceb7e9b31eee`). The binary SHA-256 was `a3c70e78f56c5797379bd14002f26170c9c8bacf8429e9220c885e5bfe6a41a6`.

The long and 8.3 paths resolved to the same owner-created bundle. The candidate returned `destination_conflict`; the sentinel file remained 29 bytes with SHA-256 `e8547d2b71e88c808442f7b59f1d137de54040bcaacdd7b0452c00b4d03626a6`. A separate policy sentinel also remained unchanged: fail-on-conflict returned `destination_conflict`, while replacement returned `split_replacement_unsupported`. Neither attempt issued a receipt.

Skip returned `skipped` with the existing active receipt. The shared lock directory already existed, but the destination-specific lock entry did not. Before and after snapshots show no destination journal, no new lock entry, and identical parent and bundle inventories.

Two concurrent writers did not both succeed. One returned `split_created`, with source-backed qualification and receipt attribution `confirmed_after_issue_attempt`. The other returned `publication_uncertain`, issued no receipt, and reported 2,115,140 retained bytes. The final snapshots contain one output and one receipt. This is conservative uncertainty reporting, not a `destination_busy` result.

The raw command results and inventories are retained outside the worktree at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/windows-x86_64/coordination-candidate-128d017/`. The final candidate evidence manifest will record each file's size and SHA-256 digest.
