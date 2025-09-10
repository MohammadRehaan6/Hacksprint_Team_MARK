# detection.py
import re
import phonenumbers
import spacy

try:
    nlp = spacy.load("en_core_web_sm")
except Exception:
    nlp = None

REGEXES = {
    "email": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "ssn_us": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "pan_in": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.I),
}

def mask_value(value, typ):
    value = str(value)
    if typ == "email":
        parts = value.split("@")
        local = parts[0]
        if len(local) <= 2:
            local_mask = "*"*len(local)
        else:
            local_mask = local[0] + "*"*(len(local)-2) + local[-1]
        return local_mask + "@" + (parts[1] if len(parts) > 1 else "...")
    if typ == "phone":
        digits = re.sub(r"\D", "", value)
        if len(digits) <= 4:
            return "*"*len(digits)
        return "*"*(len(digits)-4) + digits[-4:]
    if len(value) <= 4:
        return "*"*len(value)
    return value[:2] + "*"*(len(value)-4) + value[-2:]

def find_regex(text):
    results = []
    for typ, rx in REGEXES.items():
        for m in rx.finditer(text):
            results.append({
                "type": typ,
                "match": m.group(0),
                "start": m.start(),
                "end": m.end(),
                "context": text[max(0, m.start()-30): m.end()+30]
            })
    return results

def find_phones(text, region="IN"):
    results = []
    for m in phonenumbers.PhoneNumberMatcher(text, region):
        formatted = phonenumbers.format_number(m.number, phonenumbers.PhoneNumberFormat.E164)
        results.append({
            "type": "phone",
            "match": formatted,
            "start": m.start,
            "end": m.end,
            "context": text[max(0, m.start-30): m.end+30]
        })
    return results

def find_ner(text):
    results = []
    if nlp is None:
        return results
    doc = nlp(text)
    for ent in doc.ents:
        if ent.label_ in ("PERSON", "ORG", "GPE", "LOC", "NORP"):
            results.append({
                "type": ent.label_,
                "match": ent.text,
                "start": ent.start_char,
                "end": ent.end_char,
                "context": text[max(0, ent.start_char-30): ent.end_char+30]
            })
    return results

def analyze(text, phone_region="IN"):
    text = str(text or "")
    findings = []
    findings.extend(find_regex(text))
    findings.extend(find_phones(text, phone_region))
    findings.extend(find_ner(text))

    seen = set()
    dedup = []
    for f in findings:
        key = (f["type"], f["match"].strip().lower())
        if key in seen:
            continue
        seen.add(key)
        f["masked"] = mask_value(f["match"], f["type"])
        dedup.append(f)
    return dedup  #  Always return a list