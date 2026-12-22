"""Download one row group of nebius/SWE-rebench-openhands-trajectories (OpenHands agents resolving real GitHub issues)
for public_replay.py. Each row group is 4,096 sessions; row group 9 is the slice nothing in this repo was tuned on
(274 MB). Data only: it is read, never executed.

  python eval/trajectories/fetch_rowgroup.py 9 rg9.parquet
  python eval/trajectories/public_replay.py rg9.parquet --out counts.json

Needs `pip install huggingface_hub pyarrow` and network access to huggingface.co.
"""
import sys

import pyarrow.parquet as pq
from huggingface_hub import HfFileSystem

if len(sys.argv) != 3:
    sys.exit(__doc__)
with HfFileSystem().open("datasets/nebius/SWE-rebench-openhands-trajectories/trajectories.parquet", "rb") as f:
    table = pq.ParquetFile(f).read_row_group(int(sys.argv[1]), columns=["repo", "trajectory"])
pq.write_table(table, sys.argv[2])
print(f"wrote {table.num_rows} sessions to {sys.argv[2]}")
