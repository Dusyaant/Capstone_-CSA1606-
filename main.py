"""CLI entry point.

    python main.py --scenario S5              # one synthetic scenario
    python main.py --scenario all             # all six + comparison matrix
    python main.py --plaso p.jsonl --hayabusa h.jsonl --label CASE42   # real exports
"""
from __future__ import annotations

import argparse
import logging
import sys

from src.ingest import CustodyError
from src.pipeline import run_pipeline, run_scenario
from src.report_gen import format_matrix, format_summary, write_report
from src.synthetic_gen import SCENARIOS


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ransomware-trust-reconstructor",
                                 description="Trust-weighted ransomware timeline reconstruction.")
    ap.add_argument("--scenario", choices=[*SCENARIOS, "all"], help="synthetic scenario to run")
    ap.add_argument("--plaso", help="psort json_line export to analyse instead of a scenario")
    ap.add_argument("--hayabusa", help="hayabusa json-timeline (-L) export")
    ap.add_argument("--ground-truth", help="optional ground_truth.json for scoring custom input")
    ap.add_argument("--label", default="custom", help="report label for custom input")
    ap.add_argument("--dc-hosts", nargs="+", help="host names to treat as domain controllers (default: ^DC\\d*$)")
    ap.add_argument("--seed", type=int, default=42, help="synthetic data seed (default 42)")
    ap.add_argument("--regen", action="store_true", help="regenerate synthetic data even if present")
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--out-dir", default="output")
    ap.add_argument("--no-report", action="store_true", help="skip HTML output")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    ap = _parser()
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.ERROR, format="%(levelname)s %(message)s")
    out_dir = None if args.no_report else args.out_dir

    try:
        if args.plaso or args.hayabusa:
            result = run_pipeline(args.plaso, args.hayabusa, label=args.label, ground_truth=args.ground_truth,
                                  description="Custom evidence", dc_hosts=args.dc_hosts)
            if out_dir:
                result.report_path = write_report(result, out_dir)
            print(format_summary(result))
            return 0
        if not args.scenario:
            ap.error("give --scenario or --plaso/--hayabusa")
        targets = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
        results = [run_scenario(s, data_dir=args.data_dir, out_dir=out_dir, seed=args.seed, regen=args.regen,
                                dc_hosts=args.dc_hosts) for s in targets]
    except CustodyError as exc:
        print(f"CHAIN OF CUSTODY FAILURE: {exc}", file=sys.stderr)
        return 2

    if len(results) == 1:
        print(format_summary(results[0]))
    else:
        print(format_matrix(results))
        if out_dir:
            print("\nReports:")
            for r in results:
                print(f"  {r.report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
