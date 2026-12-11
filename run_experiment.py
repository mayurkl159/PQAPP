
import argparse
import json

from src.experiment import run_experiment


def main():
    parser = argparse.ArgumentParser(
        description=(
            "PQAPP IoV security experiment using the complete "
            "available InTAS dataset. Trust and synthetic data disabled."
        )
    )

    parser.add_argument(
        "--dataset",
        default="InTAS_highway_2",
        help="Path to the InTAS_highway_2 dataset folder."
    )

    parser.add_argument(
        "--vehicles",
        nargs="+",
        type=int,
        default=None,
        help=(
            "Optional vehicle counts. If omitted, "
            "all available sender vehicles are used."
        )
    )

    parser.add_argument(
        "--max-records",
        type=int,
        default=None,
        help=(
            "Maximum records to load. "
            "If omitted, all available records are loaded."
        )
    )

    parser.add_argument(
        "--output",
        default="results"
    )

    parser.add_argument(
        "--pseudonym-renewal-interval",
        type=int,
        default=10
    )

    args = parser.parse_args()

    result = run_experiment(
        dataset_path=args.dataset,
        output_dir=args.output,
        vehicle_counts=args.vehicles,
        max_records=args.max_records,
        pseudonym_renewal_interval=(
            args.pseudonym_renewal_interval
        )
    )

    print(json.dumps(result, indent=2, default=str))
    print("Results saved in:", args.output)


if __name__ == "__main__":
    main()
