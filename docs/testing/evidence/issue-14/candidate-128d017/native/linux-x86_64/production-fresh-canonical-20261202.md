# Apex fresh canonical FAT32 production

The run used the exact candidate executable from `128d01781cdcf7fe77f9b9114306fd3c049169a3`; its SHA-256 is `1044be169b806e6c142799063c2408d41dd350973f6986c5d1958abcccaa8c03`. The canonical 4 GiB source SHA-256 is `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`.

The recorded build used source diff `fdd77db19d28caab4089df727a1a4dff9b90c78f64129ec1b38062c6bdf6bee6`. That diff and the later reviewed `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f` diff contain test-only changes with no production publication-path changes. This run supports the candidate's production behavior; the binary was not rebuilt from the later test source diff.

The owner-provisioned backing image `/home/daniel/nscb-issue14-a2-native/fresh-canonical-20261202.img` was mounted at `/home/daniel/nscb-issue14-a2-native/mount-fresh-canonical`. Recheck before execution confirmed mount ID `7234`, `/dev/loop43`, `vfat`, `statfs` magic `0x4d44`, 4,096-byte clusters, 2,093,057 blocks, and UID/GID 1000 read/write access. NSCB ran as UID 1000. The image was a separate fixture from the preserved loop9/F486 fixture.

NSCB returned `succeeded` / `split_created` for all 4,294,967,296 bytes. The result records `source_backed_qualified`, receipt state `confirmed_committed`, and attribution `confirmed_after_issue_attempt`. Archive-attribute status is `unqualified_platform`. The private journal remains on the volume and reports 60,067 retained bytes. This run confirms software completion and readback; it provides no power-loss durability evidence.

The independent Python verifier passed on Apex and again on the archived copy. It confirmed the exact outer entries (`qualification-source-canonical-49d34802.nsp` and its manifest), inner entries `00` and `01`, reconstructed source digest, both segment digests, and the manifest digest.

| Stream member | Bytes | SHA-256 |
| --- | ---: | --- |
| Source and reconstructed stream | 4,294,967,296 | `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94` |
| `00` | 4,294,901,760 | `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d` |
| `01` | 65,536 | `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed` |
| Manifest | 526 | `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3` |

The production result, preflight and postflight mount records, journal, trust store, bundle, and both readback reports are retained under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/linux-x86_64/production-fresh-canonical-20261202/`. The separate second-source run on loop35 remains preserved.
