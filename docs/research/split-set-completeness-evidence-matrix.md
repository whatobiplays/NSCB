# Split set completeness evidence

## Experiment model

Disposable fixtures compared complete and truncated byte streams with identical visible directory entries. Fixture ground truth was stored outside the files. The resolver could not see those labels. The experiment also modeled an equal concatenation marker, but did not set or measure that marker on a host filesystem.

| Observed files | Complete and truncated cases | Result |
| --- | --- | --- |
| One four-byte member named `00` | Both cases had the same name, type, length, and SHA-256. | The visible member cannot show whether a second member was expected. |
| Two four-byte members named `00` and `01` | Both cases had the same ordered files and hashes. | Contiguous numbering through `01` cannot show whether `02` was expected. |
| A four-byte `00` and two-byte `01` | Both cases had the same sizes and hashes. | A short final visible member does not prove the sequence is complete. |

The paired fixtures were byte-for-byte identical. Directory names, observed lengths, file types, hashes computed from the observed prefix, and an unverified marker model could not distinguish the complete and truncated cases.

## Conclusion

Visible sequence rules can reject gaps, invalid names, bad lengths, or competing members. They cannot prove that the last visible member is the true end of a source. Qualification needs expected source length and digest retained independently of the split files, with a trust decision that does not come from the adjacent unsigned manifest alone.

These experiments used synthetic files and a disposable in-memory reader prototype. They did not exercise a production resolver, real segment handles, Nintendo container parsing, transfer between operating systems, FAT32 attributes, or physical-device consumption.
