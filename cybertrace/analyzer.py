from collections import Counter
from ipaddress import ip_address
from .parsers import parse_timestamp

FAILED=("failed","failure","denied","invalid password","authentication error")
SUCCESS=("success","accepted","login successful","authenticated")

def is_public_ip(value):
    try: return ip_address(value).is_global
    except ValueError: return False

def event_text(row):
    return " ".join(str(row.get(k,"")) for k in ("event","status","message")).lower()

def analyze_events(raw_events):
    rows=[]
    for raw in raw_events:
        row=dict(raw)
        row["timestamp"]=parse_timestamp(row.get("timestamp",""))
        rows.append(row)
    failed_by_ip=Counter()
    for row in rows:
        if any(term in event_text(row) for term in FAILED) and row.get("source_ip"):
            failed_by_ip[row["source_ip"]]+=1
    output=[]
    for row in rows:
        text=event_text(row); ip=row.get("source_ip","")
        severity="Informational"; detection="Routine activity"; evidence="No configured rule matched."
        if any(term in text for term in FAILED):
            count=failed_by_ip[ip] if ip else 1
            if count>=10: severity,detection,evidence="High","Possible brute-force activity",f"{count} failed authentication events from {ip or 'unknown source'}."
            elif count>=5: severity,detection,evidence="Medium","Repeated authentication failures",f"{count} failed authentication events from {ip or 'unknown source'}."
            else: severity,detection,evidence="Low","Failed authentication","An authentication failure was recorded."
        elif any(term in text for term in SUCCESS) and ip and failed_by_ip[ip]>=5:
            severity,detection,evidence="Medium","Successful login after repeated failures",f"A success-like event shares source IP {ip} with {failed_by_ip[ip]} failed events."
        elif any(term in text for term in ("privilege","sudo","admin role","permission elevated")):
            severity,detection,evidence="Medium","Privilege-related activity","The event text contains a privilege or administrator indicator."
        elif any(term in text for term in ("malware","ransomware","trojan")):
            severity,detection,evidence="Critical","Malware-related indicator","The event text contains a malware or ransomware indicator."
        elif "firewall" in text and ("blocked" in text or "deny" in text):
            severity,detection,evidence="Low","Firewall block event","A firewall block/deny was recorded."
        elif ip and is_public_ip(ip):
            evidence="Public source IP observed; this alone is not suspicious."
        row.update(severity=severity,detection=detection,evidence=evidence,source_ip_public=bool(ip and is_public_ip(ip)))
        output.append(row)
    return output
