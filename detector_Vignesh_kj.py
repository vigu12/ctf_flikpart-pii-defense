#!/usr/bin/env python3

import sys
import csv
import json
import re
from pathlib import Path

def only_digits(s):
    return re.sub(r'\D', '', s or '')

def has_10_digit(s):
    d = only_digits(s)
    return len(d) == 10

def has_12_digit(s):
    d = only_digits(s)
    return len(d) == 12

def looks_like_passport(s):
    if not s: return False
    s = str(s).strip()
    return bool(re.match(r'^[A-Za-z]{1,2}\d{6,8}$', s))

def looks_like_email(s):
    if not s: return False
    s = str(s).strip()
    return bool(re.search(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$', s))

def looks_like_upi(s):
    if not s: return False
    s = str(s).strip()
    if "@" not in s: return False
    local, _, domain = s.partition("@")
    if '.' in domain:
        return False
    return True


def find_any_in_values(record, check_fn):
    for k,v in record.items():
        try:
            if isinstance(v, (str, int, float)):
                if check_fn(str(v)):
                    return True
            elif v is not None:
                # For lists 
                if check_fn(json.dumps(v, ensure_ascii=False)):
                    return True
        except Exception:
            continue
    return False

def mask_phone(s):
    d = only_digits(s)
    if len(d) != 10:
        return "[REDACTED_PII]"
    return d[:2] + "XXXXXX" + d[-2:]

def mask_aadhar(s):
    d = only_digits(s)
    if len(d) != 12:
        return "[REDACTED_PII]"
    return d[:4] + "XXXX" + d[-4:]

def mask_passport(s):
    s = str(s)
    if len(s) <= 4:
        return "[REDACTED_PII]"
    return s[0] + "X"*(max(1,len(s)-3)) + s[-2:]

def mask_upi(s):
    local, _, domain = s.partition("@")
    if len(local) <= 2:
        lmask = (local[0] + "X") if local else "X"
    else:
        lmask = local[:2] + "X"*(max(0,len(local)-4)) + local[-2:]
    return lmask + "@" + domain

def mask_email(s):
    local, _, domain = s.partition("@")
    if len(local) <= 2:
        lmask = (local[0] + "X") if local else "X"
    else:
        lmask = local[:2] + "X"*(max(0,len(local)-4)) + local[-2:]
    return lmask + "@" + domain

def mask_name(s):
    parts = str(s).split()
    out = []
    for p in parts:
        if len(p) <= 1:
            out.append(p)
        else:
            out.append(p[0] + "X"*(len(p)-1))
    return " ".join(out)


def detect_standalone(record):
    found = set()
    # Phone detection
    for key in ("phone","contact","mobile","customer_phone"):
        if key in record and record.get(key) and has_10_digit(str(record.get(key))):
            found.add("phone")
    if find_any_in_values(record, lambda s: bool(re.search(r'\b\d{10}\b', s))):
        found.add("phone")

    # Aadhar
    if "aadhar" in record and record.get("aadhar") and has_12_digit(str(record.get("aadhar"))):
        found.add("aadhar")
    if find_any_in_values(record, lambda s: bool(re.search(r'\b\d{12}\b', s))):
        found.add("aadhar")

    # Passport
    if "passport" in record and record.get("passport") and looks_like_passport(str(record.get("passport"))):
        found.add("passport")
    if find_any_in_values(record, looks_like_passport):
        found.add("passport")

    # UPI detection
    for key in ("upi_id","upi","vpa"):
        if key in record and record.get(key) and looks_like_upi(str(record.get(key))):
            found.add("upi")
    if find_any_in_values(record, looks_like_upi):
        found.add("upi")

    return found

def detect_combinational(record):
    present = set()
    # name
    if "name" in record and record.get("name"):
        if len(str(record.get("name")).split()) >= 2:
            present.add("name")
    if record.get("first_name") and record.get("last_name"):
        present.add("name")

    # email
    if any(k in record and record.get(k) and looks_like_email(str(record.get(k)))
           for k in ("email","username","contact_email")):
        present.add("email")
    if find_any_in_values(record, looks_like_email):
        present.add("email")

    # address
    if record.get("address") and (record.get("city") or record.get("pin_code") or record.get("pincode")):
        present.add("address")

    # device and ip
    if record.get("ip_address"):
        present.add("device_or_ip")
    if record.get("device_id"):
        present.add("device_or_ip")

    return present

def redact_record(record):
    rec = dict(record)
    standalone = detect_standalone(rec)
    combinational = detect_combinational(rec)

    is_pii = False
    if standalone:
        is_pii = True
    if len(combinational) >= 2:
        is_pii = True

    if "phone" in standalone:
        for key in ("phone","contact","mobile","customer_phone"):
            if key in rec and rec.get(key):
                rec[key] = mask_phone(str(rec[key]))
        #redact any 10-digit substrings across string fields
        for k,v in list(rec.items()):
            if isinstance(v,str) and re.search(r'\b\d{10}\b', v):
                rec[k] = re.sub(r'\b(\d{2})\d{6}(\d{2})\b', r'\1XXXXXX\2', v)

    if "aadhar" in standalone:
        if "aadhar" in rec and rec.get("aadhar"):
            rec["aadhar"] = mask_aadhar(str(rec["aadhar"]))
        for k,v in list(rec.items()):
            if isinstance(v,str) and re.search(r'\b\d{12}\b', v):
                rec[k] = re.sub(r'\b(\d{4})\d{4}(\d{4})\b', r'\1XXXX\2', v)

    if "passport" in standalone and "passport" in rec and rec.get("passport"):
        rec["passport"] = mask_passport(str(rec["passport"]))

    if "upi" in standalone:
        for key in ("upi_id","upi","vpa"):
            if key in rec and rec.get(key):
                rec[key] = mask_upi(str(rec[key]))
        for k,v in list(rec.items()):
            if isinstance(v,str) and "@" in v and looks_like_upi(v):
                rec[k] = re.sub(r'([\w.\-]{1,64}@[^\s,"]+)', lambda m: mask_upi(m.group(1)), v)

    if is_pii:
        if "name" in combinational:
            if rec.get("name"): rec["name"] = mask_name(rec["name"])
            if rec.get("first_name"): rec["first_name"] = mask_name(rec["first_name"])
            if rec.get("last_name"): rec["last_name"] = mask_name(rec["last_name"])
        if "email" in combinational:
            if rec.get("email"): rec["email"] = mask_email(rec["email"])
            if rec.get("username") and looks_like_email(str(rec.get("username"))):
                rec["username"] = mask_email(rec["username"])
        if "address" in combinational:
            if rec.get("address"): rec["address"] = "[REDACTED_ADDRESS]"
            if rec.get("city"): rec["city"] = "[REDACTED_ADDRESS]"
            if rec.get("pin_code"): rec["pin_code"] = "[REDACTED_ADDRESS]"
            if rec.get("pincode"): rec["pincode"] = "[REDACTED_ADDRESS]"
        if "device_or_ip" in combinational:
            if rec.get("ip_address"): rec["ip_address"] = "[REDACTED_DEVICE_IP]"
            if rec.get("device_id"): rec["device_id"] = "[REDACTED_DEVICE]"

    return rec, is_pii

 #Main script

def main(infile_path):
    infile = Path(infile_path)
    if not infile.exists():
        print("Input file not found:", infile)
        return
    outfile = infile.parent / "redacted_output_Vignesh_kj.csv"
    with infile.open(newline='', encoding='utf-8') as f, outfile.open('w', newline='', encoding='utf-8') as out:
        reader = csv.DictReader(f)
        writer = csv.writer(out)
        writer.writerow(["record_id","redacted_data_json","is_pii"])
        for row in reader:
            rid = row.get("record_id") or row.get("id") or ""
            raw = row.get("Data_json") or row.get("data_json") or row.get("Data") or "{}"
            #JSON safely
            try:
                data = json.loads(raw)
            except Exception:
                try:
                    data = json.loads(raw.replace("'", '"'))
                except Exception:

                    data = {}
            redacted, is_pii = redact_record(data)
            writer.writerow([rid, json.dumps(redacted, ensure_ascii=False), "True" if is_pii else "False"])
    print("Output written to:", outfile)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 detector_Vignesh_Kj.py iscp_pii_dataset.csv")
        sys.exit(1)
    main(sys.argv[1])
