# Evidence path normalization record

Candidate records introduced with this correction contained local absolute paths. The records below replace those host-specific strings while retaining test results, hashes, filesystem identities, and review findings. Markdown source links were rewritten as repository-relative links. No qualification payload was altered.

| Evidence file | Before SHA-256 | Normalized SHA-256 | Path strings normalized |
| --- | --- | --- | ---: |
| `docs/testing/evidence/issue-14/candidate-050880/README.md` | `af03ec4c30271c78a6a9909dd99664198cb3f3f63e17dac8eb13a520f0ce1937` | `1a2985b743823ec33fdfd71d66bad2324563b6c778d008e4c5d702f9586f25d8` | 1 |
| `docs/testing/evidence/issue-14/candidate-050880/coverage/coverage-run.log` | `4a1491b97f1c3a4edb9a0629559df94355f8e8fd641cf7c008e047f5de52b2c9` | `65f42b022066d2cc86560dadcb0e2542c814a4779b8720b3d65905432c282af9` | 1 |
| `docs/testing/evidence/issue-14/candidate-050880/coverage/summary.json` | `012ee3fb7c2cfde18acbcd57e70fdc0553e09828ab455040eec14d1b3db5ed63` | `e8bd6a3ce9d58041330bb6efeae286538e16888f5304d509f1b793dab21d42b8` | 58 |
| `docs/testing/evidence/issue-14/candidate-050880/regression-tests/direct-fat32-regressions.log` | `7e1e6f67fc76b0cc9af1fc2a7ae7e72fe79cd12ae01dbe5820dca0dc342a3925` | `97672d1df7f4209acaddc8fca93e205431a69d9f20af28893e454104c1e5149e` | 1 |
| `docs/testing/evidence/issue-14/candidate-050880/repository-validation/make-all.log` | `48a49cfc2956b428ba749b1037aee4c2acd62bb465b1af59b122ba4ccacff8bb` | `c73c58eb9807d7a2631b9015402d7bbd1f831f701f46e6fd3ec03b81bdb5f1e2` | 40 |
| `docs/testing/evidence/issue-14/candidate-050880/reviews/cubic-review-corrected.md` | `876e79bd05ba85705784da3b6b2b3b7b9a702f52f72b912026ac88ef36daff1b` | `59207a49579b968f13008316b60df3b1c3f83f7a286a8bbf876537f8b6c318d9` | 1 |
| `docs/testing/evidence/issue-14/candidate-050880/reviews/cubic-review-initial.md` | `95938a092aa63ec622bcc5d4db70e89fda5709174ab099c6c608ab00ca786933` | `31deb0959ded2973aa267b08315382f13704f387176c5a0516ced05af3a90092` | 8 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/diskutil-info-after.txt` | `5964b3e84a2dcac3663d9833c8140e71ff57bbb5028172ae723ff59b626a5f14` | `db94ef4200e1ce0a8007ed083780b308861a648ed4b3c2c9e8c68198bb0b786d` | 1 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/diskutil-info-before.txt` | `9b3dde9297242e044e8d9e774aae952df662ab1b30185daa7cd74ee127b4699c` | `0a591037a1b3bd283846f962aa3c6e141a30e6028d53205ecd2e8fe476ee6190` | 1 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/resolve-result.json` | `65f7fbc83e85fead292164879daf79bd96cd48bee404d38977d36b3e51a4a0f1` | `97e1b264084b089f6808fd76720dcce595db21dcf92297e08f59c32993b306a3` | 3 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/source-generator.json` | `d8110e9c16f05ca33737facf20893db21d7c2be64f2da6c5dd63b4d8aa4f3550` | `141ce178581f40d7f658160cb141e3d80f8d00c84abb1ad9e969034e034a6010` | 1 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/space-after.txt` | `2f15d5548a58a9e108260972f7ac70f28bb95fcb13e7598cdfcc8dafa0ff0e8e` | `a0e5a297298197aa85ab14f0f1c700594555807ac0727666a65f8a6a4fd9ec21` | 1 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/space-before.txt` | `d876dbd9b39e319cb83dc7897d60e64910885e68a163051aebddfed09ec8aca3` | `38d271d084d892cf8430ddd419c8b3996ef0889975e0696d3e8730ad7b44b8bd` | 1 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/split-result-default-state-reuse.json` | `f5055838b04f72d51bc50062277fc84832eab449ca3509b2548305cad1057067` | `e8d61cbc0ff3841f2d08df2ce2b33c7eb5980eb19ce1e2795dbca3ea845f286a` | 9 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/split-result.json` | `a2fc3fc5e755501bc0bac7611931a61333ebc95ee90449c85b701c6a6e6ac1e1` | `55e16811148eadb927bdc6291ff73d301500227d3658f07d3e8910a856538a24` | 9 |
| `docs/testing/evidence/issue-14/candidate-7878457/native/macos/raw/state-root.txt` | `82068b1e4d072e26501a091e4f14c671094eb874ab9e04e239d2cd41044e4719` | `6573c985c4be78c218ed6c5212bab0c7e93ac872a0250dff12be421ac8c78f8e` | 2 |

The transformations replace the approved implementation worktree with `<implementation-worktree>`, the local home with `<user-home>`, and the mounted qualification/state roots with `<fixture-mount>` and `<empty-state-root>`. The original absolute path values are not needed to reproduce the synthetic fixture or verify the recorded digests.

## Candidate f2e4b34

The machine record at
[`candidate-f2e4b34/path-normalization-results.json`](candidate-f2e4b34/path-normalization-results.json)
lists 113 path replacements across 35 evidence files. It retains two runnable
qualification scripts with fixture coordinates as procedure inputs. The
compressed coverage payload was normalized after decompression: the payload
SHA-256 changed from
`d87bf516c6a6f57238cf82ec425adc6b10cea5728058bdd62ae7a92a9843d7ad` to
`bf68d8bd8b25c226b48a3dda93abd61d0764ef73a5beb63090467954b40043d9`.
The recompressed file is 4,352,646 bytes with SHA-256
`6b239afd11a35f430cc781f8924020287bee3b19a2234c7805f0712eadbd63bd`.
The profile archive manifest records the payload and archive-part hashes.
