"""NEWS2-style early warning score used as a *workflow* signal, not a diagnosis.

This is an operational triage aid for a ward board. It is not a certified
medical device and must never replace bedside assessment or local protocol.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Vitals:
    respiratory_rate: int
    spo2: int
    on_oxygen: bool
    systolic_bp: int
    heart_rate: int
    temperature_c: float
    consciousness: str  # A / V / P / U  or "Confusion"


def _band(value: float, bands: list[tuple[float | None, float | None, int]]) -> int:
    for lo, hi, score in bands:
        if lo is not None and value < lo:
            continue
        if hi is not None and value >= hi:
            continue
        return score
    return 0


def news2(v: Vitals) -> dict:
    """Compute a NEWS2-compatible score and recommended response band.

    Scale 1 (standard SpO2) is used. Consciousness scores 3 unless Alert.
    """
    rr = _band(
        v.respiratory_rate,
        [(None, 9, 3), (9, 12, 1), (12, 21, 0), (21, 25, 2), (25, None, 3)],
    )
    spo2 = _band(
        v.spo2,
        [(None, 92, 3), (92, 94, 2), (94, 96, 1), (96, None, 0)],
    )
    air = 2 if v.on_oxygen else 0
    sbp = _band(
        v.systolic_bp,
        [(None, 91, 3), (91, 101, 2), (101, 111, 1), (111, 220, 0), (220, None, 3)],
    )
    hr = _band(
        v.heart_rate,
        [(None, 41, 3), (41, 51, 1), (51, 91, 0), (91, 111, 1), (111, 131, 2), (131, None, 3)],
    )
    temp = _band(
        v.temperature_c,
        [(None, 35.1, 3), (35.1, 36.1, 1), (36.1, 38.1, 0), (38.1, 39.1, 1), (39.1, None, 2)],
    )
    cons = 0 if v.consciousness.upper().startswith("A") else 3

    total = rr + spo2 + air + sbp + hr + temp + cons
    if total >= 7:
        band = "emergency"
        response = "Immediate senior review. Consider critical-care outreach."
        acuity = "critical"
    elif total >= 5:
        band = "urgent"
        response = "Urgent registrar review. Increase observations."
        acuity = "sick"
    elif total >= 3:
        band = "watch"
        response = "Increase observations. Inform nurse in charge / SHO."
        acuity = "watch"
    else:
        band = "routine"
        response = "Continue routine observations."
        acuity = "stable"

    return {
        "score": total,
        "components": {
            "respiratory_rate": rr,
            "spo2": spo2,
            "oxygen": air,
            "systolic_bp": sbp,
            "heart_rate": hr,
            "temperature": temp,
            "consciousness": cons,
        },
        "band": band,
        "response": response,
        "suggested_acuity": acuity,
    }


def risk_flags(diagnosis: str, notes: str) -> list[str]:
    text = f"{diagnosis} {notes}".lower()
    flags: list[str] = []
    mapping = [
        (("stemi", "nstemi", "acs", "infarct"), "ACS pathway"),
        (("pe", "embolism", "dvt"), "VTE risk"),
        (("sepsis", "neutropen"), "Sepsis screen"),
        (("bleed", "inr", "warfarin", "doac"), "Bleed / anticoagulation"),
        (("aki", "creatinine", "dialysis"), "Renal alert"),
        (("k+", "hyperkalaem", "potassium"), "Electrolyte alert"),
        (("fall", "confused", "delirium"), "Safety / delirium"),
        (("palliative", "dnacpr", "end of life"), "Ceiling of care documented"),
    ]
    for keys, label in mapping:
        if any(k in text for k in keys):
            flags.append(label)
    return flags
