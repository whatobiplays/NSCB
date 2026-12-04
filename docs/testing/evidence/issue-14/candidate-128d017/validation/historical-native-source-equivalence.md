# Reusing historical native production runs

The macOS arm64 run used candidate `6b38ed5b9d668364f397a3a97b636484eaa565a7`. The Windows x86_64 run used `72fefd4fa93031da5bbf0a599b169dbf479ecd72`. Both were compared with candidate `128d01781cdcf7fe77f9b9114306fd3c049169a3` before their readback evidence was reused.

The source comparison found changes in `src/split_operation.rs`, `src/split_operation/direct_fat32.rs`, and, for the macOS comparison, a lint attribute in `src/operation.rs`. In the Split files, the production-area hunks add or widen test hooks behind `cfg(test)` or `debug_assertions`; the other changes extend tests. The optimized release branch excludes those hooks when debug assertions are disabled. `src/split_trust.rs`, `src/split_manifest.rs`, `src/split_reader.rs`, and `src/engine.rs` did not change between either historical candidate and 128d017.

The historical production runs therefore remain evidence for the unchanged optimized byte-publication and readback path. They do not establish behavior for the debug-only archive-status injector. The ARM64 and Linux x86_64 runs used 128d017 directly.

The archived Git diffs are under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/validation/historical-source-comparison/`. The macOS diff is 15,012 bytes with SHA-256 `a1f092cecd9681970198b7d4973577c57d80a9a9afe172ddd8ef0c5275dd000c`; the Windows diff is 14,457 bytes with SHA-256 `3d235a28e56e62a86a27d85bfcbc1062cd53cb0807a70e98da8086da99fa443c`. `comparison-index.json` records both commands' inputs and changed-file summaries. This comparison does not claim identical compiler output or a rerun of the older platforms at 128d017.


The final test-only source diff has SHA-256 `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`. It moves the process-loss checkpoint behind serialized receipt confirmation, waits for exact marker bytes, and uses the trust module's shared test-only checkpoint helper. The review record confirms that these edits are gated from release compilation and leave the optimized publication path unchanged. Existing native production evidence remains tied to its original executable hashes and source comparisons; the final source diff does not require refreshing the byte-publication path, but it does not change the candidate identity recorded by those runs.
