"""Motore di supporto tecnico guidato. Non esegue riconoscimento visivo AI."""
from defect_database import DEFECTS

REQUIRED_FIELDS = ["Materiale / grado", "Macchina / tonnellaggio", "Stampo / cavità",
                   "Temperatura fuso (°C)", "Temperatura stampo (°C)",
                   "Velocità / profilo iniezione", "Pressione mantenimento",
                   "Tempo mantenimento (s)", "Tempo raffreddamento (s)"]

def build_guidance(defect, fields, description=""):
    """Restituisce indicazioni legate alla categoria scelta dall'operatore.
    Non attribuisce probabilità causali né deduce cause dai pixel.
    """
    selected = defect if defect in DEFECTS else "Altro / non identificato"
    data = DEFECTS[selected]
    present = [k for k in REQUIRED_FIELDS if (fields.get(k) or "").strip()]
    missing = [k for k in REQUIRED_FIELDS if not (fields.get(k) or "").strip()]
    completeness = round(100 * len(present) / len(REQUIRED_FIELDS))
    return {
        "selected_defect": selected,
        "classification_source": "scelta/conferma dell'operatore",
        "visual_ai_active": False,
        "data_completeness_percent": completeness,
        "provided_critical_fields": present,
        "missing_critical_fields": missing,
        "visual_indicators": data["indizi"],
        "causes_to_check": list(data["cause"]),
        "recommended_tests": list(data["prove"]),
        "warning": data["attenzione"],
        "operator_description": description or "Non specificata",
        "interpretation": "Le cause sono ipotesi da verificare associate alla categoria selezionata; non sono ordinate per probabilità e non derivano dall'analisi della fotografia."
    }
