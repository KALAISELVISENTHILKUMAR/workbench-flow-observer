# Flow Observation Review

**Standalone Windows, macOS, and Linux setup:** Python 3.11+. The server opens the app in your browser and runs on this computer only. Run `py -3 server.py` on Windows or `python3 server.py` on macOS/Linux. If the browser does not open, visit the localhost URL printed in the terminal. This repo includes the shared local UI, API, and opt-in history, so the combined workbench is not required.

Default address: http://127.0.0.1:8793/. Run `python verify.py` for this app and HTTP tests. This is an AI-assisted portfolio project; the linked Devpost award belongs to the original team. [Maintainer portfolio](https://github.com/KALAISELVISENTHILKUMAR).

Use an authorized CSV or newline-delimited JSON export to review observed service traffic without collecting packets or making network requests. Paste text or upload one UTF-8 file. Up to 4 MB and 25,000 rows per run.

- Required columns: `timestamp` (timezone-aware ISO 8601 or epoch seconds), `source`, `destination`, `bytes` (nonnegative integer).
- Alternative columns: `ts`, `src`/`id.orig_h`, `dst`/`id.resp_h`, `byte_count`, or both `orig_bytes` and `resp_bytes`. For the latter, the two byte counts are combined under the source–destination conversation orientation; they are not directional throughput.
- Optional: `action` is grouped into known firewall actions plus unspecified/other; `options.top` selects 1–50 conversation pairs.
- Returns individual active minute buckets (last 120), top links, and an observed sample rate. The rate divides recorded bytes by elapsed time between the first and last observations; same-timestamp captures have no rate. This is not link capacity or proof of packet loss. Include only data you are permitted to inspect; raw endpoint labels appear in the result.

Original implementation inspired by [PingPoint (Devpost)](https://devpost.com/software/pingpoint-1sa0rf). No integration with that project or code reuse. Tests: `python -m unittest discover -s projects/networking/flow-observer -v`.
