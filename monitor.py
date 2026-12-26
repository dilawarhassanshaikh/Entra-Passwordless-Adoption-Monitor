"""Offline, evidence-first passwordless rollout assessment. Python 3.10+."""
import argparse
import csv
import datetime as dt
import json
from collections import Counter
from pathlib import Path

MAP_VERSION = "1"
PASSKEY = {"fido2", "passkeydevicebound", "passkeydeviceboundauthenticator", "passkeysynced", "passkey"}
HELLO = {"windowshelloforbusiness"}
PHONE_SIGN_IN = {"passwordlessmicrosoftauthenticator"}
TELEPHONY = {"mobilephone", "alternatemobilephone", "officephone"}
OTHER_MFA = {"microsoftauthenticatorpush", "softwareonetimepasscode", "hardwareoath", "hardwareoathtoken", "softwareoath", "softwareoathtoken"}
CERT = {"certificatebasedauthentication", "certificatebasedauthenticationmultifactor", "x509certificate", "x509certificatemultifactor"}
OTHER = {"email", "securityquestions", "temporaryaccesspass", "password"}
KNOWN = PASSKEY | HELLO | PHONE_SIGN_IN | TELEPHONY | OTHER_MFA | CERT | OTHER
OBSERVED = {"fido2 security key": "Passkey/FIDO2", "fido2": "Passkey/FIDO2", "passkey": "Passkey/FIDO2",
            "passkey (fido2)": "Passkey/FIDO2", "windows hello for business": "WHfB",
            "passwordless phone sign-in": "Authenticator phone sign-in",
            "microsoft authenticator passwordless": "Authenticator phone sign-in",
            "sms": "SMS", "voice": "Voice", "voice call": "Voice",
            "text message": "SMS", "phone call": "Voice"}

def timestamp(value):
    try:
        t = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return t.astimezone(dt.timezone.utc) if t.tzinfo else None
    except (ValueError, TypeError):
        return None

def index(seq, name):
    if not isinstance(seq, list):
        raise ValueError(f"{name} must be a list")
    out = {}
    for obj in seq:
        key = str(obj.get("id", "")).lower()
        if not key or key in out:
            raise ValueError(f"Missing or duplicate identifier in {name}")
        out[key] = obj
    return out

def tri(value):
    return "Yes" if value is True else "No" if value is False else "Unknown"

def assess(snapshot, scope=None):
    if snapshot.get("schema") != 1 or snapshot.get("complete") is not True:
        raise ValueError("Incomplete or unsupported snapshot; no assessment or notification queue produced")
    collected = timestamp(snapshot.get("collectedAt"))
    if not collected or not snapshot.get("tenant") or not snapshot.get("cohort"):
        raise ValueError("Missing collection time, tenant or cohort")
    roster = index(snapshot.get("users"), "roster")
    registrations = index(snapshot.get("registration"), "registration")
    usage_meta = snapshot.get("usage") or {}
    usage_start = timestamp(usage_meta.get("start"))
    usage_end = timestamp(usage_meta.get("end"))
    usage_complete = usage_meta.get("complete") is True and usage_start and usage_end and usage_start < usage_end <= collected
    usage = index(usage_meta.get("users", []), "usage") if usage_complete else {}
    rows = []
    for uid, user in roster.items():
        reg = registrations.get(uid)
        supplied = (scope or {}).get(uid, {})
        active = user.get("accountEnabled") is True
        is_admin = tri((reg or {}).get("isAdmin"))
        # UserType and isAdmin are hints, not proof of external identity or Global Administrator.
        cohort = supplied.get("cohort", "unknown").lower()
        deadline = {"feb": "2027-02-01", "jul": "2027-07-01"}.get(cohort, "Verify applicable wave")
        provider = supplied.get("provider", "unknown").lower()
        tele_scope = supplied.get("sms_voice_in_scope", "unknown").lower()
        fresh_at = timestamp((reg or {}).get("lastUpdatedDateTime"))
        fresh = fresh_at is not None and dt.timedelta(0) <= collected-fresh_at <= dt.timedelta(hours=60)
        raw = (reg or {}).get("methodsRegistered")
        valid_methods = isinstance(raw, list) and all(isinstance(x, str) and x.strip() for x in raw)
        methods = {x.lower() for x in raw} if valid_methods else set()
        known = active and reg is not None and fresh and valid_methods
        unfamiliar = sorted(methods - KNOWN)
        passkey, hello, phone, certificate, telecom = [bool(methods & k) for k in [PASSKEY, HELLO, PHONE_SIGN_IN, CERT, TELEPHONY]]
        phishing = passkey or hello
        if not active:
            state = "Excluded / account not confirmed enabled"
        elif not known:
            state = "Registration evidence unknown"
        elif phishing:
            state = "Passkey or WHfB registered"
        elif unfamiliar or certificate:
            state = "Review other / unmapped credential"
        elif phone:
            state = "Phone sign-in only (not phishing-resistant)"
        elif (reg or {}).get("isPasswordlessCapable") is True:
            state = "Review inconsistent capability"
        else:
            state = "No tracked passwordless registration"
        observed = usage.get(uid, {})
        successful = observed.get("successfulInteractive", 0)
        found = set(observed.get("methods", [])) & set(OBSERVED.values())
        sign_in = "Not collected / incomplete"
        if usage_complete:
            sign_in = "No recent successful interactive sign-in" if successful == 0 else (
                ", ".join(sorted(found)) if found else "Successful sign-in, tracked method not observed")
        # Registration can imply potential dependence, not effective MFA or lockout.
        alternative = phishing or phone or bool(methods & OTHER_MFA) or certificate
        if not active:
            retirement = "Excluded"
        elif not known or unfamiliar:
            retirement = "Unknown - verify evidence"
        elif provider == "customer":
            retirement = "Customer telecom declared - verify"
        elif tele_scope == "no":
            retirement = "Out of SMS/voice scope declared - verify"
        elif telecom and not alternative:
            retirement = "Potential SMS/voice-only exposure"
        elif tele_scope == "yes" or telecom or bool(found & {"SMS", "Voice"}):
            retirement = "SMS/voice exposure - verify alternative"
        else:
            retirement = "No SMS/voice evidence - verify scope"
        # Review queue only. No mails, mutations or blanket guest sends.
        notify = known and not unfamiliar and not certificate and not phishing and (reg or {}).get("isPasswordlessCapable") is not True and user.get("userPrincipalName")
        action = "Review evidence"
        if not active:
            action = "No enrollment outreach"
        elif state == "Passkey or WHfB registered":
            action = "Pilot sign-in and verify policy scope"
        elif notify:
            action = "Verify rollout scope, then invite to enroll"
        elif state.startswith("Phone sign-in"):
            action = "Consider phishing-resistant migration"
        rows.append(dict(id=uid, upn=user.get("userPrincipalName") or "", department=user.get("department") or "Unspecified",
            userType=user.get("userType") or "Unknown", admin=is_admin, enabled=active, deadline=deadline,
            cohort=cohort, provider=provider, sms_scope=tele_scope, state=state, retirement=retirement,
            passkey=tri(passkey if known else None), whfb=tri(hello if known else None),
            phone_sign_in=tri(phone if known else None), certificate=tri(certificate if known else None),
            capability=tri((reg or {}).get("isPasswordlessCapable") if known else None),
            mfa_capable=tri((reg or {}).get("isMfaCapable") if known else None),
            sspr_capable=tri((reg or {}).get("isSsprCapable") if known else None),
            observed=sign_in, observed_methods=sorted(found), methods=", ".join(sorted(methods)),
            unfamiliar=", ".join(unfamiliar), report_updated=(reg or {}).get("lastUpdatedDateTime") or "",
            action=action, notify=bool(notify)))
    return sorted(rows,key=lambda r:(not r["notify"],r["retirement"]!="Potential SMS/voice-only exposure",r["upn"]))

def delta(current, previous, rows, earlier):
    if any(current.get(k) != previous.get(k) for k in ("tenant","cohort","schema")) or not timestamp(previous.get("collectedAt")) < timestamp(current.get("collectedAt")):
        raise ValueError("Previous snapshot must be older and share tenant, cohort and schema")
    a,b = {r["id"]:r for r in earlier},{r["id"]:r for r in rows}
    known=lambda r: r["enabled"] and r["passkey"] != "Unknown" and not r["unfamiliar"]
    has=lambda r: r["passkey"]=="Yes" or r["whfb"]=="Yes"
    common=set(a)&set(b)
    eligible=[k for k in common if known(a[k]) and known(b[k])]
    return dict(previous=previous["collectedAt"], added=len(set(b)-set(a)), removed=len(set(a)-set(b)),
                newly_registered=sum(not has(a[k]) and has(b[k]) for k in eligible),
                possible_loss=sum(has(a[k]) and not has(b[k]) for k in eligible), incomparable=len(common)-len(eligible))

def safe_cell(x):
    s = str(x)
    return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\t","\r","\n")) else s

FIELDS = ["id","upn","department","userType","admin","enabled","deadline","cohort","provider","sms_scope","state","retirement","passkey","whfb","phone_sign_in","certificate","capability","mfa_capable","sspr_capable","observed","methods","unfamiliar","report_updated","action"]

def write_csv(path, rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=FIELDS,lineterminator="\n")
        w.writeheader()
        for row in rows:
            w.writerow({k:safe_cell(row[k]) for k in FIELDS})

def load_scope(path):
    if not path: return {}
    with path.open(encoding="utf-8-sig",newline="") as f:
        rows=list(csv.DictReader(f))
    out=index(rows,"scope")
    for r in out.values():
        if r.get("cohort") not in {"feb","jul","unknown"} or r.get("provider") not in {"microsoft","customer","unknown"} or r.get("sms_voice_in_scope") not in {"yes","no","unknown"}:
            raise ValueError("Invalid scope row; use documented enumerations")
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("snapshot",type=Path); p.add_argument("--scope",type=Path); p.add_argument("--previous",type=Path); p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    snapshot=json.loads(args.snapshot.read_text(encoding="utf-8-sig"))
    scope=load_scope(args.scope)
    rows=assess(snapshot,scope)
    changes=None
    if args.previous:
        previous=json.loads(args.previous.read_text(encoding="utf-8-sig"))
        changes=delta(snapshot,previous,rows,assess(previous,scope))
    data={"collectedAt":snapshot["collectedAt"],"cohort":snapshot["cohort"],"synthetic":snapshot.get("synthetic") is True,
          "usage":{k:v for k,v in (snapshot.get("usage") or {}).items() if k!="users"},"policy":snapshot.get("policy") or {},
          "mappingVersion":MAP_VERSION,"changes":changes,"rows":rows}
    args.output.mkdir(parents=True,exist_ok=False)
    write_csv(args.output/"all-users.csv",rows)
    write_csv(args.output/"enrollment-review.csv",[r for r in rows if r["notify"]])
    (args.output/"assessment.json").write_text(json.dumps(data,indent=2),encoding="utf-8")
    template=(Path(__file__).parent/"dashboard.html").read_text(encoding="utf-8")
    (args.output/"dashboard.html").write_text(template.replace("__REPORT_JSON__",json.dumps(data,ensure_ascii=True).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")),encoding="utf-8")
    print(f"{len(rows)} roster users; {sum(r['notify'] for r in rows)} enrollment review candidates. Outputs are confidential unless synthetic.")

if __name__=="__main__":
    main()
