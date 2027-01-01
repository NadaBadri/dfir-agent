# Test fixtures

These files are third-party public test data used only to validate dfir-agent's parsers.

| File | Source | Notes |
|---|---|---|
| `security.evtx` | https://github.com/williballenthin/python-evtx (`tests/data/security.evtx`) | Windows Security log, 2,261 records (2016–2017), Apache-2.0 |
| `ext4_with_binaries.dd` | https://github.com/log2timeline/plaso (`test_data/ext4_with_binaries.dd`) | 10 MB ext4 volume image, Apache-2.0 |
| `image-split.E01`, `image-split.E02` | https://github.com/log2timeline/plaso (`test_data/image-split.E01/.E02`) | split EWF set with MBR + ext2 partition, Apache-2.0 |
| `NTUSER.DAT` | https://github.com/mkorman90/regipy (`regipy_tests/data/NTUSER.DAT.xz`) | NTUSER hive with Run key + 62 UserAssist records |
| `SYSTEM.xz` | https://github.com/mkorman90/regipy (`regipy_tests/data/SYSTEM.xz`) | compressed Windows SYSTEM hive (417 services, LSA, Session Manager, USBSTOR) |

Synthetic ext4 images, fake memory blobs and synthetic EVTX events are generated at test runtime; no
real personal or customer data is included. Large real memory samples (e.g. M57 Patents) are not
committed; put them under `tests/fixtures/large/` (git-ignored).
