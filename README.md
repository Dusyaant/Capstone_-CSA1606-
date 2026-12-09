# ransomware-trust-reconstructor

This prototype rebuilds a ransomware intrusion timeline from **Plaso** (`psort -o json_line`) and **Hayabusa** (`json-timeline -L`) exports. It scores every event for how far it can be trusted, flags anti-forensic activity, and reports phase-level conclusions with calibrated confidence.

It depends only on the standard library, `pydantic`, `jinja2` and `pytest`.

```bash
pip install -r requirements.txt
python main.py --scenario S5          # one scenario: terminal summary + output/report_S5.html
python main.py --scenario all         # all six scenarios + comparison matrix
python main.py --plaso case/psort.jsonl --hayabusa case/hayabusa.jsonl --label CASE42   # real exports
python -m src.synthetic_gen --scenario all --out data                                    # data only
python -m pytest -q
```

## Pipeline

| Module | Responsibility |
|---|---|
| `src/schema.py` | Pydantic models `ForensicEvent`, `GapFinding`, `ReconstructedClaim`, `CustodyRecord`, plus shared key and time helpers |
| `src/ingest.py` | Parses Plaso EVTX XML, `$MFT` and USN records and Hayabusa rule hits. Hashes each input with SHA-256 before and after reading and raises `CustodyError` if the hash changes. Merges Plaso and Hayabusa views of the same record. Rebuilds USN paths from the `$MFT` |
| `src/trust_layer.py` | Computes R, K, T and C. Detects Event 4616 clock skew, `$SI`/`$FN`/USN timestomping, Event 1102/104 log clearing, record-ID holes and silent channels |
| `src/correlator.py` | Context-aware mapping to six ATT&CK phases, then noisy-OR claims |
| `src/metrics.py` | Ordering accuracy (with a raw-timestamp baseline), phase precision and recall, tamper recall, false positives, Brier score |
| `src/report_gen.py` | Terminal tables and the self-contained dark-mode HTML dashboard |
| `src/synthetic_gen.py` | Deterministic LockBit-style evidence and `ground_truth.json` for S0–S5 |

## Trust model

```
C_event = R_source × K_clock × T_timestamp
C_claim = 1 − ∏(1 − C_event_i)      (noisy-OR over de-duplicated evidence)
```

- **R** (source reliability): DC EVTX 0.95 > endpoint EVTX 0.85 > USN 0.75 > `$FN` 0.70 > `$SI` 0.55.
- **K** (clock confidence): an Event 4616 with |offset| ≥ 60 s rebases every later event on that host. Those events get `K = 1/(1 + 0.25·|Δh|)`, so a 2 h jump gives K = 0.667. Routine sub-second w32time syncs are ignored.
- **T** (timestamp trust) depends on how the `$SI` creation time compares with `$FN` and the USN `FILE_CREATE` record:

  | Condition | T |
  |---|---|
  | `$SI` earlier than `$FN` or the USN create record | 0.3 |
  | The above, and `$SI` is whole-second while `$FN` is not | 0.2 |
  | Whole-second `$SI` alone | 0.8 (flagged only, since archive tools cause this too) |

  A suspected `$SI` is rebased to the `$FN` time.
- **Gaps:** Event 1102 (Security log cleared) and 104 (System log cleared) are reported. Record-ID discontinuities are checked on Plaso-backed records only, because Hayabusa emits rule hits only. A channel is reported as silent when its gap is larger than both 10 × its median spacing and 15 minutes, while at least 5 events appear elsewhere on the same host in that window. A channel that stops logging before the rest of the host (a trailing silence) is also reported.

## Scenarios (seed 42)

| | Injected | Findings | Order (raw → corrected) | Phase recall | Brier |
|---|---|---|---|---|---|
| S0 | none | 0 | 1.000 → 1.000 | 1.000 | 0.0001 |
| S1 | 1102 + 104 clear on WS01 | 2/2 | 1.000 → 1.000 | 0.872 | 0.0025 |
| S2 | Sysmon disabled 45 min | 1/1 | 1.000 → 1.000 | 0.891 | 0.0050 |
| S3 | `$SI` back-dated | 1/1 | 0.992 → 1.000 | 1.000 | 0.0000 |
| S4 | +2 h clock jump | 1/1 | 0.918 → 1.000 | 1.000 | 0.0005 |
| S5 | all of the above | 5/5 | 0.880 → 1.000 | 0.741 | 0.1049 |

There are zero false positives in every scenario. In S5 the WS01 credential-access evidence is destroyed entirely: it was only ever in Sysmon, which was disabled, and Security, which was cleared. The report shows that phase as **MISSED**.

## Limitations

These are deliberate for a prototype:

- **Phase rules are heuristic.** They include an IOC list for ransom extensions and note names.
- **Backward clock jumps can't be fully disambiguated** by timestamp alone.
- **The noisy-OR assumes independent evidence,** which over-states confidence when artefacts share a cause.
