"""Run the I09 baseline, delay-only, and loss-only loopback comparison."""

import argparse
from pathlib import Path

from .runner import ROOT
from .scenarios import run_impairment_comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=ROOT / "results")
    parser.add_argument("--state", type=Path, default=ROOT / "state")
    parser.add_argument("--base-port", type=int, default=19601)
    args = parser.parse_args()
    directory, result = run_impairment_comparison(
        args.results, args.state, args.base_port
    )
    print(f"I09 {result['status']}: {directory / 'summary.json'}")


if __name__ == "__main__":
    main()
