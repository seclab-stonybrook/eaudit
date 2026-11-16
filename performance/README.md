# Throttling time-series support

This directory contains the one diagnostic path used by the paper evaluation:

- `get_throttling_data` runs one defended workload and captures timestamped
  ring and quota telemetry.
- `get_ring_pressure_bytes.py` converts that log to CSV.

The supported caller is `eval/defense/run_throttling_profile`. These tools do not select
another defense policy; they run the same serialized-byte controller with its
4 ms default window.
