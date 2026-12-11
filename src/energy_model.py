
"""
Energy model for the PQAPP IoV security experiment.

"""

from dataclasses import dataclass, asdict


@dataclass
class EnergyPowerProfile:
    # Illustrative assumptions only.
    # Replace these with documented device power measurements.
    authentication_w: float = 2.0
    key_establishment_w: float = 2.0
    communication_w: float = 1.0
    audit_w: float = 1.5


def energy_joules(time_ms, power_w):
    """Convert execution time and power into estimated energy (joules)."""
    return (float(time_ms) / 1000.0) * float(power_w)


def calculate_energy(
    authentication_ms,
    key_establishment_ms,
    communication_ms,
    audit_ms,
    profile=None,
):
    """Calculate model-based energy estimates for one experiment scenario."""

    if profile is None:
        profile = EnergyPowerProfile()

    authentication_j = energy_joules(
        authentication_ms, profile.authentication_w
    )

    key_establishment_j = energy_joules(
        key_establishment_ms, profile.key_establishment_w
    )

    communication_j = energy_joules(
        communication_ms, profile.communication_w
    )

    audit_j = energy_joules(audit_ms, profile.audit_w)

    total_j = (
        authentication_j
        + key_establishment_j
        + communication_j
        + audit_j
    )

    return {
        "authentication_energy_j": authentication_j,
        "key_establishment_energy_j": key_establishment_j,
        "communication_energy_j": communication_j,
        "audit_energy_j": audit_j,
        "total_energy_j": total_j,
        "energy_power_profile": asdict(profile),
        "energy_measurement_type": "model_based_estimate",
    }
