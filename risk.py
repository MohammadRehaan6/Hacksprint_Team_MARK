# risk.py
WEIGHTS = {
    "ssn_us": 40,
    "credit_card": 30,
    "pan_in": 30,
    "phone": 12,
    "email": 8,
    "PERSON": 4,
    "ORG": 3,
    "GPE": 2,
    "LOC": 2,
    "NORP": 2
}

def compute_score(findings):
    if not findings:
        return {"score": 100, "deduction": 0, "breakdown": []}  #  Always return a dict

    total_weight = sum(f["weight"] for f in findings)
    deduction = min(total_weight, 100)
    score = max(0, 100 - deduction)
    breakdown = [{"type": f["type"], "match": f["match"], "weight": f["weight"]} for f in findings]
    return {"score": score, "deduction": deduction, "breakdown": breakdown}  #  Explicit return
