# Logger fixtures

`canedge-*.mf4` are sample logs from [CSS-Electronics/api-examples](https://github.com/CSS-Electronics/api-examples)
(MIT licence, Copyright CSS Electronics), unmodified:

| File | Source path | What it exercises |
|---|---|---|
| `canedge-unfinalized-vlsd.mf4` | `data-processing/LOG/FCBF0606/00003482/00000001-60B621D9.MF4` | never finalized, records of several groups interleaved, data bytes in a VLSD group |
| `canedge-virtual-channels.mf4` | `other/sample-data/fw-01-09/00000001.MF4` | bus number and IDE stored as conversions with no bits in the record |
| `canedge-finalized-sd.mf4` | `other/matlab-basics/LOG_datastore/3BA199E2/00000164/00000005-60FEB5A8.MF4` | finalized, data bytes in an `##SD` block |

`asammdf-hl.mf4` was written by python-can's `MF4Writer` (asammdf 8.8): compressed data behind `##HL`/`##DL`.

The counts and checksums the tests expect come from asammdf's own reading of the same files
(`bench/judge_logger_files.py`).
