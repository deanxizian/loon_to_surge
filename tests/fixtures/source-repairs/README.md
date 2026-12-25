# Reviewed Kelee source compatibility repairs

The ten October raw `.lpx` fixtures are the exact read-only upstream snapshot captured
at **2026-10-02 10:55:24 UTC**. `provenance.json` records the official URL, full
current source SHA-256, full prior source SHA-256, exact original line numbers
and hashes, replacement hashes, and expected repaired full-file SHA-256.
The previous intent comes from the tracked `Loon/` source at revision
`a991b1d3a6b9af719dedc1be8a2c767e8f4228f0`.

The October repairs cover the following cases.

- Eight files: fifteen empty object/array replacements across thirteen directives
  use explicit JQ with the same existing-path guards as the previous conversion.
  Strings in any other source or endpoint are not coerced.
- JiaXiaoDrive: restore the exact baseline URL guard and all twelve deletion
  paths that the malformed upstream migration lost. The V2 `/i` URL flag is
  retained, and no deletion rule is silently discarded.
- SF-Express: restore the exact complete baseline JSON payload. Independently
  decoding the raw action arguments proved that all 432 characters / 446 UTF-8
  bytes of the current body are an unchanged prefix of the baseline body.
  The latter has 23,756 UTF-8 bytes and three root `obj` entries. Its hash is
  recorded instead of duplicating the complete large prior source file.

`source_repairs.py` contains the reviewed replacement bytes so conversion needs
no historical checkout, network, or downloaded code. All file and line assertions
are checked before returning corrected text. Raw upstream files remain intact;
correction occurs only in memory and emits explicit `source-repair-applied`
reports, including original/repaired hashes and prior-source provenance.

An unknown version of one of these filenames is **not** patched with old data.
It receives a fatal `source-repair-blocked` report and requires renewed review.
The exact known baseline and already-repaired versions are accepted unchanged.
Other filenames are outside this policy. A corrected future upstream version
must be reviewed and its obsolete repair pin removed or superseded explicitly.

The tests execute only generated JQ on synthetic JSON; no upstream JavaScript
runs. They verify all fifteen typed replacements, missing-target/parent guards,
all twelve deletion paths, unchanged unrelated source lines, policy-mismatch
atomicity, strict generated JSON validation, and preservation of fixture bytes.

## December URL checks

The `december/` files preserve the two upstream responses reviewed on
2026-12-16. Exact URLs and SHA-256 digests for files, original lines, edited
lines and final bytes are in `scripts/source_repairs.py`. The prior baseline
has the same defects, so no older digest bypasses the checks.

- `Umetrip_remove_ads.lpx` lines 14 and 17 used an optional p, matching
  `htt` and `http`. The corrected patterns match `http` and `https`.
  Grouping both hosts under the same scheme and path also prevents matches
  on unrelated IP paths or a hostname embedded in a different site's URL.
- `Remove_ads_by_keli.lpx` line 119 gets the same scheme correction only.
  Neither repair expands the MITM host list.

The Swift tests read the shipped module expressions. The Python tests
compare modified lines, verify the input hashes and reject source drift.

## Hub migration on 2026-12-26 (Asia/Shanghai)

`hub-2026-12.json` holds the responses from `https://hub.kelee.one/plugins/<filename>`
as arrays of UTF-8 lines. Join each array with LF without trimming or adding
a newline. This preserves trailing spaces in upstream comments. The full
raw and corrected SHA-256 pins and line numbers live in `scripts/source_repairs.py`.

All eleven repaired configurations were compared in source order with the
previously reviewed results. RedPaper and Umetrip moved scripts to
`https://hub.kelee.one/js/` with identical relative paths. The Umetrip
matcher and its replacement both retain the new address. The other nine
effective configurations match their predecessors exactly. The JiaXiaoDrive
response now has the reviewed URL guard and all twelve deletion paths in
the same order. Its parsed rewrite matches the previous repair. It receives
no patch. Regression tests check these results and reject unknown versions.
