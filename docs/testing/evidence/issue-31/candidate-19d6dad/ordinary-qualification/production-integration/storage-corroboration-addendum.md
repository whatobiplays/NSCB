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

The DBI documentation historically describes the bottom-left
`96.99/239 GB` display as occupied capacity over total capacity. That is the
documentation's interpretation; it was not independently established for
firmware 23.5.0 and DBI 905-ru in the guest trial. The displayed `239 GB`
total is consistent in magnitude with the MTP result of 238.7031 GiB if the
display rounds binary units, but the unit convention was not verified. Do not
treat `96.99 GB` as a measured occupied-space or free-space value for the
tested DBI version.

The independent free-space comparison is the owner's 96.9 GB Switch System
Settings observation recorded above, not the DBI bottom-left value. It
corroborates the MTP result at the displayed precision, but not byte-for-byte:
the display's unit base and exact byte value were not captured.

## Scope and limitations

The historical guest result remains evidence of protocol feasibility in the
UTM guest. It does not establish direct macOS host interface availability.
The earlier busy-interface failure and first guest trial's inconclusive
result remain in the record. No new hardware operation is recorded here.
Direct-host availability and final release qualification remain outstanding
under Issue #47.
