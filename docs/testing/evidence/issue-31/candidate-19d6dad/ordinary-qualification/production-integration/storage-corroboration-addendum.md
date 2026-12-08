# Issue #31 storage comparison addendum

This addendum records the storage comparison clarified during production
integration planning. It supplements the existing guest-trial reports; it does
not edit or replace them.

## Preserved guest result

The second UTM guest trial completed the approved read-only DBI exchange,
closed the positively owned MTP session, and released its USB resources. The
trial selected the SD Card by the exact reported description `1: SD Card`.
The guest result records total capacity of 256,305,528,832 bytes
(238.7031 GiB) and free space of 104,135,524,352 bytes (96.9838 GiB).

The owner separately reported 96.9 GB free in Switch System Settings. That
report is a useful independent comparison at the displayed precision. The
system display's unit base and exact byte value were not captured, so this is
not a byte-for-byte comparison. The MTP free-space value is 104.1355 decimal
GB, or 96.9838 GiB; a display labelled `GB` can differ according to the
device's unit convention and rounding.

## Corrected DBI display interpretation

The DBI documentation describes the bottom-left `96.99/239 GB` display as
occupied capacity over total capacity. The `239 GB` portion is consistent with
the MTP total at the displayed precision. The `96.99 GB` portion is occupied
space and must not be treated as the free-space reading. The independent
free-space comparison above uses the owner's Switch System Settings report,
not that DBI display value.

## Scope and limitations

The historical guest result remains evidence of protocol feasibility in the
UTM guest. It does not establish direct macOS host interface availability.
The earlier busy-interface failure and first guest trial's inconclusive
result remain in the record. No new hardware operation is recorded here.
Direct-host availability and final release qualification remain outstanding
under Issue #47.
