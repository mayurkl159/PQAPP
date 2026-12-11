


from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

import numpy as np
import pandas as pd

from .data_loader import load_dataset
from .registration import TrustedAuthority
from .key_establishment import establish_hybrid_secret
from .authentication import authenticate_vehicle_rsu
from .secure_communication import SecureChannel
from .pseudonym_management import PseudonymManager
from .audit import AsyncAuditOutbox
from .energy_model import EnergyPowerProfile, energy_joules


def _num(value):
    
    try:
        if pd.isna(value):
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _json_default(value):
    
    if isinstance(value, np.integer):
        return int(value)

    if isinstance(value, np.floating):
        return float(value)

    if isinstance(value, Path):
        return str(value)

    return str(value)


def run_experiment(
    dataset_path="InTAS_highway_2",
    output_dir="results",
    vehicle_counts=None,
    max_records=None,
    pseudonym_renewal_interval=10,
):
   

    if not dataset_path:
        raise ValueError(
            "Provide the path to your actual InTAS dataset."
        )

    if max_records is not None and int(max_records) < 1:
        raise ValueError(
            "max_records must be positive or None."
        )

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------
    # 1. Load the actual InTAS dataset
    # ---------------------------------------------------------

    df, data_info = load_dataset(
        dataset_path,
        max_records=max_records,
    )

    if df.empty:
        raise ValueError(
            "The InTAS dataset contains no usable records."
        )

    if "sender_id" not in df.columns:
        raise ValueError(
            "The dataset does not contain sender_id."
        )

    df["sender_id"] = df["sender_id"].astype(str)

    sender_ids = list(
        dict.fromkeys(df["sender_id"].tolist())
    )

    if not sender_ids:
        raise ValueError(
            "No sender IDs were found in the InTAS dataset."
        )

    # If no vehicle counts are provided, use every sender.
    if vehicle_counts is None:
        vehicle_counts = (len(sender_ids),)

    print("\n========== DATASET INFORMATION ==========")
    print("Dataset path:", data_info["dataset_path"])
    print("Total records loaded:", len(df))
    print("Distinct sender vehicles:", len(sender_ids))
    print("Vehicle scenarios:", vehicle_counts)
    print("Maximum records:", max_records)
    print("Synthetic data: DISABLED")
    print("Trust calculation: DISABLED")
    print("Receiver endpoint: RSU_1 (modeled endpoint)")
    print("==========================================\n")

    (out / "dataset_inspection.json").write_text(
        json.dumps(
            data_info,
            indent=2,
            default=_json_default,
        ),
        encoding="utf-8",
    )

    # ---------------------------------------------------------
    # 2. Initialize result collections and energy profile
    # ---------------------------------------------------------

    all_summaries = []
    all_messages = []
    all_audits = []

    energy_profile = EnergyPowerProfile()

    # ---------------------------------------------------------
    # 3. Run the requested vehicle scenarios
    # ---------------------------------------------------------

    for requested_vehicles in vehicle_counts:

        requested_vehicles = int(requested_vehicles)

        if requested_vehicles < 1:
            raise ValueError(
                "Vehicle counts must be positive integers."
            )

        # Do not request more vehicles than exist in the data.
        selected_vehicle_count = min(
            requested_vehicles,
            len(sender_ids),
        )

        selected = set(
            sender_ids[:selected_vehicle_count]
        )

        scenario = df[
            df["sender_id"].isin(selected)
        ].copy()

        if scenario.empty:
            print(
                "Skipping empty scenario:",
                requested_vehicles,
            )
            continue

        scenario_name = (
            f"vehicles_{selected_vehicle_count}"
        )

        scenario_dir = out / scenario_name

        scenario_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        print("\nStarting scenario:", scenario_name)
        print("Selected sender vehicles:", len(selected))
        print("Records to process:", len(scenario))

        # -----------------------------------------------------
        # 4. Initialize scenario audit database
        # -----------------------------------------------------

        db = scenario_dir / "audit_outbox.sqlite"

        for suffix in ("", "-wal", "-shm"):

            database_file = Path(
                str(db) + suffix
            )

            if database_file.exists():
                database_file.unlink()

        # -----------------------------------------------------
        # 5. Register sender vehicles and RSU
        # -----------------------------------------------------

        ta = TrustedAuthority()

        registration_start = time.perf_counter()

        vehicle_credentials = {}
        vehicle_keys = {}
        pseudonyms = {}

        for vehicle_id in sorted(selected):

            credential, public_key, secret_key = (
                ta.register_endpoint(
                    vehicle_id,
                    "vehicle",
                )
            )

            vehicle_credentials[vehicle_id] = credential

            vehicle_keys[vehicle_id] = (
                public_key,
                secret_key,
            )

            pseudonyms[vehicle_id] = (
                PseudonymManager(lifetime_s=300)
            )

        # The dataset does not provide a receiver vehicle ID.
        # RSU_1 is the explicitly modeled receiver endpoint.
        rsu_id = "RSU_1"

        (
            rsu_credential,
            rsu_public_key,
            rsu_secret_key,
        ) = ta.register_endpoint(
            rsu_id,
            "rsu",
        )

        registration_ms = (
            time.perf_counter() - registration_start
        ) * 1000.0

        # -----------------------------------------------------
        # 6. Initialize counters and audit
        # -----------------------------------------------------

        audit = AsyncAuditOutbox(str(db))

        key_times = []
        authentication_times = []
        communication_times = []
        renewal_times = []

        signature_bytes_total = 0
        communication_bits_total = 0

        authenticated_count = 0
        decrypted_count = 0

        replay_attempts = 0
        replay_rejections = 0

        pseudonym_renewals = 0

        message_rows = []

        # Per-vehicle message counters avoid repeatedly scanning
        # the complete message_rows list.
        per_vehicle_message_count = {
            vehicle_id: 0
            for vehicle_id in selected
        }

        # -----------------------------------------------------
        # 7. Process actual InTAS records
        # -----------------------------------------------------

        for _, row in scenario.iterrows():

            vehicle_id = str(row["sender_id"])

            vehicle_credential = (
                vehicle_credentials[vehicle_id]
            )

            (
                vehicle_public_key,
                vehicle_secret_key,
            ) = vehicle_keys[vehicle_id]

            # -------------------------------------------------
            # 7.1 Hybrid key establishment
            # -------------------------------------------------

            start_time = time.perf_counter()

            hybrid = establish_hybrid_secret()

            key_ms = (
                time.perf_counter() - start_time
            ) * 1000.0

            key_times.append(key_ms)

            # -------------------------------------------------
            # 7.2 Mutual authentication
            # -------------------------------------------------

            start_time = time.perf_counter()

            authentication = authenticate_vehicle_rsu(
                ta,
                vehicle_credential,
                vehicle_public_key,
                vehicle_secret_key,
                rsu_credential,
                rsu_public_key,
                rsu_secret_key,
                hybrid["session_secret"],
            )

            authentication_ms = (
                time.perf_counter() - start_time
            ) * 1000.0

            authentication_times.append(
                authentication_ms
            )

            authenticated_count += 1

            signature_bytes_total += (
                int(
                    authentication[
                        "vehicle_signature_bytes"
                    ]
                )
                + int(
                    authentication[
                        "rsu_signature_bytes"
                    ]
                )
            )

            # -------------------------------------------------
            # 7.3 Extract original dataset message information
            # -------------------------------------------------

            message_id = row.get("message_id")

            if (
                message_id is None
                or pd.isna(message_id)
            ):
                message_id = (
                    f"source-row-{int(row['source_row_index'])}"
                )

            pseudonym = (
                pseudonyms[vehicle_id]
                .current["pseudonym"]
            )

            payload = {
                "message_id": str(message_id),
                "sender_id": vehicle_id,
                "sender_alias": row.get("sender_alias"),
                "receiver_endpoint": rsu_id,
                "send_time": row.get("send_time"),
                "receive_time": row.get("receive_time"),
                "sender_speed": _num(
                    row.get("sender_speed")
                ),
                "sender_acceleration": _num(
                    row.get("sender_acceleration")
                ),
                "sender_heading": _num(
                    row.get("sender_heading")
                ),
                "position": row.get("position"),
                "driver_profile": row.get("driver_profile"),
            }

            plain_message = json.dumps(
                payload,
                sort_keys=True,
                default=_json_default,
            ).encode()

            # -------------------------------------------------
            # 7.4 Secure communication
            # -------------------------------------------------

            session_id = uuid.uuid4().hex

            session_key = (
                authentication["keys"]["v2r_application"]
            )

            transmitter = SecureChannel(
                session_key,
                session_id,
            )

            receiver = SecureChannel(
                session_key,
                session_id,
            )

            start_time = time.perf_counter()

            encrypted_record = transmitter.encrypt(
                plain_message
            )

            recovered_message = receiver.decrypt(
                encrypted_record
            )

            decryption_success = (
                recovered_message == plain_message
            )

            decrypted_count += int(
                decryption_success
            )

            # -------------------------------------------------
            # 7.5 Replay detection
            # -------------------------------------------------

            replay_attempts += 1

            try:
                receiver.decrypt(encrypted_record)
                replay_rejected = False

            except ValueError:
                replay_rejected = True
                replay_rejections += 1

            communication_ms = (
                time.perf_counter() - start_time
            ) * 1000.0

            communication_times.append(
                communication_ms
            )

            wire_bytes = len(
                json.dumps(
                    encrypted_record,
                    separators=(",", ":"),
                ).encode()
            )

            protected_message_bits = wire_bytes * 8

            communication_bits_total += (
                protected_message_bits
            )

            # -------------------------------------------------
            # 7.6 Pseudonym management
            # -------------------------------------------------

            manager = pseudonyms[vehicle_id]

            per_vehicle_message_count[vehicle_id] += 1

            messages_from_vehicle = (
                per_vehicle_message_count[vehicle_id]
            )

            renewed = False
            renewal_ms = 0.0

            if (
                pseudonym_renewal_interval > 0
                and messages_from_vehicle
                % pseudonym_renewal_interval == 0
            ):

                renewal_start = time.perf_counter()

                manager.renew(handover=True)

                renewal_ms = (
                    time.perf_counter() - renewal_start
                ) * 1000.0

                renewed = True
                pseudonym_renewals += 1

            renewal_times.append(renewal_ms)

            # -------------------------------------------------
            # 7.7 Audit event
            # -------------------------------------------------

            audit.enqueue(
                {
                    "event_type": (
                        "authenticated_vehicle_message"
                    ),
                    "outcome": (
                        "success"
                        if decryption_success
                        else "decrypt_failure"
                    ),
                    "pseudonym": pseudonym,
                    "timestamp": time.time(),
                }
            )

            # -------------------------------------------------
            # 7.8 Store individual message results
            # -------------------------------------------------

            message_rows.append(
                {
                    "scenario": scenario_name,
                    "source_row_index": int(
                        row["source_row_index"]
                    ),
                    "message_id": str(message_id),
                    "sender_id": vehicle_id,
                    "receiver_endpoint": rsu_id,
                    "pseudonym": pseudonym,
                    "authentication_success": True,
                    "decryption_success": decryption_success,
                    "replay_attempted": True,
                    "replay_rejected": replay_rejected,
                    "hybrid_key_establishment_ms": key_ms,
                    "authentication_ms": authentication_ms,
                    "secure_communication_ms": communication_ms,
                    "ciphertext_record_bytes": wire_bytes,
                    "protected_message_bits": (
                        protected_message_bits
                    ),
                    "pseudonym_renewed": renewed,
                }
            )

        # -----------------------------------------------------
        # 8. Process and verify audit records
        # -----------------------------------------------------

        audit_start = time.perf_counter()

        committed_events = audit.process_pending()

        audit_ms = (
            time.perf_counter() - audit_start
        ) * 1000.0

        chain_valid = audit.verify_chain()

        audit.close()

        # -----------------------------------------------------
        # 9. Calculate total execution times
        # -----------------------------------------------------

        total_authentication_ms = float(
            sum(authentication_times)
        )

        total_key_establishment_ms = float(
            sum(key_times)
        )

        total_communication_ms = float(
            sum(communication_times)
        )

        total_audit_ms = float(audit_ms)

        records_processed = len(scenario)

        # -----------------------------------------------------
        # 10. Calculate model-based energy consumption
        # -----------------------------------------------------

        authentication_energy_j = energy_joules(
            total_authentication_ms,
            energy_profile.authentication_w,
        )

        key_establishment_energy_j = energy_joules(
            total_key_establishment_ms,
            energy_profile.key_establishment_w,
        )

        secure_communication_energy_j = energy_joules(
            total_communication_ms,
            energy_profile.communication_w,
        )

        audit_energy_j = energy_joules(
            total_audit_ms,
            energy_profile.audit_w,
        )

        total_energy_j = (
            authentication_energy_j
            + key_establishment_energy_j
            + secure_communication_energy_j
            + audit_energy_j
        )

        energy_per_authenticated_message_j = (
            total_energy_j
            / max(authenticated_count, 1)
        )

        # -----------------------------------------------------
        # 11. Calculate performance metrics
        # -----------------------------------------------------

        summary = {
            "scenario": scenario_name,

            "requested_vehicles": requested_vehicles,
            "selected_sender_vehicles": len(selected),

            "records_available": records_processed,
            "records_processed": records_processed,

            "successfully_authenticated": authenticated_count,

            "authentication_rate_pct": (
                100.0
                * authenticated_count
                / max(records_processed, 1)
            ),

            "successful_decryptions": decrypted_count,

            "decryption_success_rate_pct": (
                100.0
                * decrypted_count
                / max(authenticated_count, 1)
            ),

            "registration_time_ms": registration_ms,

            "average_hybrid_key_establishment_ms": (
                float(np.mean(key_times))
                if key_times else 0.0
            ),

            "average_mldsa_mutual_authentication_ms": (
                float(np.mean(authentication_times))
                if authentication_times else 0.0
            ),

            "average_secure_communication_ms": (
                float(np.mean(communication_times))
                if communication_times else 0.0
            ),

            "communication_overhead_bits": (
                communication_bits_total
            ),

            "communication_overhead_bits_per_record": (
                communication_bits_total
                / max(records_processed, 1)
            ),

            "signature_bytes_total": signature_bytes_total,

            "replay_attempts": replay_attempts,
            "replay_rejections": replay_rejections,

            "replay_detection_rate_pct": (
                100.0
                * replay_rejections
                / max(replay_attempts, 1)
            ),

            "pseudonym_renewals": pseudonym_renewals,

            "average_pseudonym_renewal_ms": (
                float(np.mean(renewal_times))
                if renewal_times else 0.0
            ),

            "audit_events": authenticated_count,
            "committed_audit_events": committed_events,

            "audit_commit_rate_pct": (
                100.0
                * committed_events
                / max(authenticated_count, 1)
            ),

            "audit_processing_ms": audit_ms,
            "audit_chain_valid": bool(chain_valid),

            # Energy metrics in joules
            "authentication_energy_j": (
                authentication_energy_j
            ),

            "key_establishment_energy_j": (
                key_establishment_energy_j
            ),

            "secure_communication_energy_j": (
                secure_communication_energy_j
            ),

            "audit_energy_j": audit_energy_j,

            "total_energy_j": total_energy_j,

            "energy_per_authenticated_message_j": (
                energy_per_authenticated_message_j
            ),

            "energy_measurement_type": (
                "model_based_estimate"
            ),

            "energy_power_profile": {
                "authentication_w": (
                    energy_profile.authentication_w
                ),
                "key_establishment_w": (
                    energy_profile.key_establishment_w
                ),
                "communication_w": (
                    energy_profile.communication_w
                ),
                "audit_w": energy_profile.audit_w,
            },

            "trust_calculation": False,
            "synthetic_data_used": False,
        }

      

    # ---------------------------------------------------------
    # 13. Check that at least one scenario completed
    # ---------------------------------------------------------

    if not all_summaries:
        raise RuntimeError(
            "No experiment scenarios produced results."
        )

    summary_df = pd.DataFrame(all_summaries)

    # ---------------------------------------------------------
    # 14. Save combined CSV files
    # ---------------------------------------------------------

    summary_df.to_csv(
        out / "performance_results.csv",
        index=False,
    )

    pd.DataFrame(all_messages).to_csv(
        out / "message_results.csv",
        index=False,
    )

    pd.DataFrame(all_audits).to_csv(
        out / "audit_results.csv",
        index=False,
    )

    # ---------------------------------------------------------
    # 15. Save separate energy results
    # ---------------------------------------------------------

    energy_columns = [
        "scenario",
        "requested_vehicles,
        "selected_sender_vehicles",
        "records_processed",
        "authentication_energy_j",
        "key_establishment_energy_j",
        "secure_communication_energy_j",
        "audit_energy_j",
        "total_energy_j",
        "energy_per_authenticated_message_j",
        "energy_measurement_type",
    ]

    summary_df[energy_columns].to_csv(
        out / "energy_results.csv",
        index=False,
    )

    # ---------------------------------------------------------
    # 16. Save complete experiment summary
    # ---------------------------------------------------------

    full_summary = {
        "framework": (
            "PQAPP"
        ),

        "dataset": data_info,

        "receiver_endpoint": (
            "RSU_1 (modeled endpoint; absent from source records)"
        ),

        "energy_measurement_type": (
            "Model-based estimate using configured power assumptions"
        ),

        "energy_note": (
            "Energy estimates use power multiplied by measured "
            "execution time. Secure communication energy represents "
            "local processing, not wireless radio transmission. "
            "Registration and pseudonym renewal energy are excluded."
        ),

        "audit_note": (
            "Local SQLite hash-chained audit prototype; "
            "not a distributed blockchain."
        ),

        "results": all_summaries,
    }

    (out / "experiment_summary.json").write_text(
        json.dumps(
            full_summary,
            indent=2,
            default=_json_default,
        ),
        encoding="utf-8",
    )

    # ---------------------------------------------------------
    # 17. Generate experiment figures
    # ---------------------------------------------------------

    import matplotlib

    matplotlib.use("Agg")

    import matplotlib.pyplot as plt

    charts = [
        (
            "average_mldsa_mutual_authentication_ms",
            "Average ML-DSA authentication time (ms)"
            "figure1_authentication_time.png",
        ),

        (
            "average_hybrid_key_establishment_ms",
            "Average hybrid key establishment time (ms)",
            "figure2_key_establishment.png",
        ),

        (
            "communication_overhead_bits_per_record",
            "Communication overhead (bits/record)",
            "figure3_communication_overhead.png",
        ),

        (
            "audit_processing_ms",
            "Audit processing time (ms)",
            "figure4_audit_latency.png",
        ),

        (
            "authentication_rate_pct",
            "Authentication success rate (%)"
            "figure5_authentication_rate.png",
        ),

        (
            "average_secure_communication_ms",
            "Average secure communication processing time (ms)",
            "figure6_secure_communication.png",
        ),

        (
            "total_energy_j"
            "Total estimated energy consumption (J)",
            "figure7_energy_consumption.png",
        ),

        (
            "energy_per_authenticated_message_j",
            "Estimated energy per authenticated message (J)",
            "figure8_energy_per_message.png",
        ),
    ]

    figure_dir = out / "figures"

    figure_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    chart_df = pd.DataFrame(all_summaries)

    for column, label, filename in charts:

        fig, ax = plt.subplots(
            figsize=(7, 4.5)
        )

        ax.plot(
            chart_df["requested_vehicles"],
            chart_df[column],
            marker="o",
            linewidth=2,
        )

        ax.set_xlabel(
            "Configured sender-vehicle count"
        )

        ax.set_ylabel(label)
        ax.set_title(label)

        ax.grid(
            True,
            alpha=0.3,
        )

        fig.tight_layout()

        fig.savefig(
            figure_dir / filename,
            dpi=300,
            bbox_inches="tight",
        )

        plt.close(fig)

    # ---------------------------------------------------------
    # 18. Final report
    # ---------------------------------------------------------

    print("\n==========================================")
    print("EXPERIMENT COMPLETED")
    print("==========================================")
    print("Dataset records loaded:", len(df))
    print("Distinct sender vehicles:", len(sender_ids))
    print("Scenarios completed:", len(all_summaries))
    print("Results directory:", out.resolve())
    print(
        "Energy CSV:",
        (out / "energy_results.csv").resolve(),
    )
    print(
        "Figures directory:",
        figure_dir.resolve(),
    )

    return full_summary
