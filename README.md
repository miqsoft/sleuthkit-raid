# The Sleuth Kit RAID-recovery extension

Release of the TSK extension from the paper *Recover What You Can, Report What You Can't: Forensic Data Recovery from Damaged Software RAID Arrays* (DFRWS EU 2027). The Dissect extension from the same paper is at https://github.com/miqsoft/dissect-raid. It adds a RAID layer to The Sleuth Kit that reads degraded arrays and pools (missing members, unreadable sectors given as ddrescue mapfiles, or both) and returns a file's recoverable bytes plus a list of gaps in file offsets (offset, length, reason) and parity-rebuilt ranges. The original TSK README is `README.upstream.md`.

## Test it (about 10 minutes, Linux)

Tested on Ubuntu 24.04, x86-64, g++ 13.

```
sudo apt install build-essential autoconf automake libtool pkg-config libssl-dev libsqlite3-dev zlib1g-dev
./bootstrap && ./configure --disable-java
make -j4 test/raid/raid_tests
RAID_TEST_TMPDIR=$(mktemp -d) test/raid/raid_tests
```

Expected: `All tests passed (77857 assertions in 241 test cases)`. Run it from the repository root; from another directory, also set `TSK_RAID_TEST_DATA=<repo>/test/raid/data`. A few cases print a warning and skip because they need external data:

- **Dissect fixtures** (from the companion Dissect repository): set `RAID_TEST_MD_DATA=<dissect>/dissect.volume/tests/_data/md`, and `BTRFS_FIXTURES=<dir>` holding the gunzipped `dissect.btrfs/tests/_data/btrfs-*.bin.gz`. Expected: 79121 assertions in 241 test cases.
- **Evaluation corpus** (multi-GiB, not included): set `RAID_CORPUS=<corpus root>` (the dataset on Zenodo: https://doi.org/10.5281/zenodo.25126541). The ddrescue mapfiles of the bad-sector cases these tests read are bundled in `test/raid/data/mapfiles/`. With everything set: 79248 assertions in 241 test cases.

## Try the reader

```
make tools/raidtools/tsk_raidread
tools/raidtools/tsk_raidread --format md --images d0.raw d1.raw d2.raw --mapfiles d0.map d1.map d2.map \
  --target-path /some/file --out-data file.bin --out-meta file.json
```

`file.json` lists the gaps and rebuilt ranges. Formats: `md`, `ddf`, `lvm`, `imsm`, `shr`, `btrfs`, `zfs`, `draid`, `snapraid`, `auto`. The header of `tools/raidtools/tsk_raidread.cpp` documents all options.

## What is in here

- Paper pin: `e5da376` for the random suite; for the other results `ff5f94d76`, plus one change in this repository's second commit: `--eof-known` also applies in the ZFS walk (`--opt walk=all_files`), where an L0 block that the survivor read cannot rebuild is rebuilt with the zero padding past the file's end (file size from the file's own dnode) and served only if the block checksum verifies. Without `--eof-known` the walk reads exactly as at the pin. Diff against upstream sleuthkit (`develop` at 424ee3ce5, the 4.13.0 release merge): `CHANGES/sleuthkit.patch`.
- `--opt per_position=1` (ZFS walk, RAID-Z survivor reads): an uncompressed L0 data block that cannot be rebuilt whole is read per sector position instead of being dropped as one gap, each rebuilt range with its verdict. With `--eof-known` it reproduces the paper's RAID-Z per-position row: 224 of 491 survivor sets exact, 0 wrong bytes.
- `tsk/raid/`: the RAID layer (mapfile reader, partial reads with gap lists, backends for md, DDF, LVM2, IMSM, SHR, Btrfs, ZFS RAID-Z, dRAID, mirrors, SnapRAID).
- `tools/raidtools/tsk_raidread.cpp`: the command-line reader.
- `tsk/fs/ext2fs.cpp`: fallback to verified backup superblocks and group descriptors.
- `tsk/fs/btrfs/`, `tsk/fs/zfs/`, `tsk/pool/` (Btrfs/ZFS parts): a port of the published pool code of Hilgert et al. (prior work), with its authors' headers kept.
- `test/raid/`: unit tests.

## Upstream

We are submitting these changes to The Sleuth Kit one at a time. The RAID layer adds a new layer and a new read interface (data plus a gap list), so it starts as a discussion with the maintainers before any code. This table links each issue or pull request once it is open.

| Change | Where | Route | Status |
|---|---|---|---|
| ext4 fallback to verified backup superblocks and group descriptors | `tsk/fs/ext2fs.cpp` | feature | planned |
| RAID layer: mapfile reader, partial reads with gap lists in file offsets | `tsk/raid/` | discussion first: new layer and interface | planned |
| md, DDF, LVM2, IMSM and SHR backends, `tsk_raidread` | `tsk/raid/`, `tools/raidtools/` | features, after the layer | planned |
| SnapRAID backend | `tsk/raid/` | feature, after the layer | planned |
| Btrfs, ZFS RAID-Z, dRAID and mirror backends | `tsk/raid/` | after the pool code below is upstream | planned |
| Port of the pool code of Hilgert et al. | `tsk/pool/`, `tsk/fs/btrfs/`, `tsk/fs/zfs/` | not ours, so we do not submit it | not submitted |

## Note

The first commit (`fd87e36`, Release snapshot) is the code that produced the paper's results, except the random suite, which comes from the pinned `e5da376`. It was prepared for double-blind review: history removed, and identifying paths, project names and internal labels removed from comments, messages and test names. That preparation changed no code path. Later commits change code: fixes for bugs found after the paper, a check verdict on every recovered range (`recovered` entries in the JSON output), and, with `--eof-known`, the served EOF-padding rebuild that the block checksum cannot decide: if other bytes of a ZFS block stay lost, a rebuild that takes the zero padding past the file's end as known is served only where the zdb listing says the block is not encrypted (`"encrypted": false`), no spare parity disagrees and every readable padding sector is zero, with the row's own verdict (`parity cross-check agrees` or `unverifiable rebuild`) and the remaining bytes as gaps. To reproduce the paper's numbers, check out the first commit, and `e5da376` for the random suite. Some `--opt` values are short commit ids that select a reader variant; they are part of the interface and were kept.
