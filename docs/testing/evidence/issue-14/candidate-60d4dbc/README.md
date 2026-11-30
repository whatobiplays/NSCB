# Historical direct FAT32 qualification

These records are bound to candidate `60d4dbcb1e0e86990c1136f18ce0324da76f29c1`, tree `7145b3b2d3a07a1845a1b5dc21523a05f82bc975`. They describe the state before the receipt and recovery corrections in the current candidate. They remain useful for history and do not qualify the corrected code.

The `macos`, `apex`, and `obigaming` directories contain native run results, source and segment hashes, manifest checks, resolver output, receipt reuse, journal evidence, and fixture preflight records. The `arm64` directory contains the native GitHub Actions result and its fixture evidence. The Windows and macOS readback scripts are in `scripts/`.

The independent readback scripts hash the 4 GiB APFS source, hash segments `00` and `01` separately, and stream those segments in order into a second SHA-256 calculation. Each recorded reconstructed length and digest matches the source. NSCB resolver output is recorded separately. These checks establish byte equality for this candidate; they do not establish external-consumer visibility or power-loss durability.

The native ARM64 qualification run was [46420154093](https://github.com/whatobiplays/NSCB/actions/runs/46420154093). The full CI run completed on attempt 2 of [46420153973](https://github.com/whatobiplays/NSCB/actions/runs/46420153973); the first attempt's macOS NSP semantic job was canceled before runner assignment.

`SHA256SUMS.txt` records the hashes of the preserved files in this directory, excluding itself.

The three candidate output bundles were later removed from the disposable macOS, Apex, and OBIGAMING FAT32 fixtures to make room for corrected-candidate reruns. The exact paths, fixture identities, guarded content hashes, and retained-evidence disposition are recorded in `fixture-purge.txt`. The raw bundle payloads were intentionally purged; the candidate-bound results, hashes, transaction journal, and independent verification scripts remain here.
