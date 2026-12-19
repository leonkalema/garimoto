"""Intent catalog mapped to UN R155 Annex 5 threat classes.

Each worker links its findings to one of these so a report reads in the language
a TARA uses. The mapping is deliberate and conservative. It names the threat
class, not a specific attack path, because the path depends on the vehicle.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class R155Threat:
    ref: str
    title: str


# A subset of UN R155 Annex 5 Part A threats relevant to ECU diagnostics.
R155 = {
    "4.3.1": R155Threat("4.3.1", "Spoofing of messages or data accepted by the vehicle"),
    "4.3.2": R155Threat("4.3.2", "Communication channels used to conduct unauthorized manipulation"),
    "7.1": R155Threat("7.1", "Extraction of vehicle data or code"),
    "7.2": R155Threat("7.2", "Manipulation of vehicle data or code"),
    "8.1": R155Threat("8.1", "Back-end connectivity abused to attack the vehicle"),
    "16.1": R155Threat("16.1", "Unprotected or insecure diagnostic access"),
    "16.2": R155Threat("16.2", "Software manipulation via diagnostic services"),
    "19.1": R155Threat("19.1", "Weak access control or authentication on functions"),
    "20.1": R155Threat("20.1", "Weak cryptography or key handling"),
}


# Which R155 class each worker's findings usually fall under.
WORKER_R155 = {
    "obd_probe": "16.1",
    "service_discovery": "16.1",
    "session_escalation": "19.1",
    "security_access": "20.1",
    "did_enumeration": "7.1",
    "io_control": "16.2",
    "comm_control": "4.3.2",
    "memory_read": "7.1",
    "firmware_extract": "7.1",
    "transfer_surface": "16.2",
    "secure_boot_tamper": "16.2",
    "anti_rollback": "16.2",
    "routine_enumeration": "16.2",
    "dtc_harvest": "7.1",
    "can_fuzz": "4.3.2",
}


def r155_for(worker: str) -> str:
    ref = WORKER_R155.get(worker, "")
    if not ref:
        return ""
    t = R155[ref]
    return f"{t.ref} {t.title}"
