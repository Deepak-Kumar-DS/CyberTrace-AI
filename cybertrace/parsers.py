import csv, io, json
from datetime import datetime, timezone

ALIASES = {"time":"timestamp","@timestamp":"timestamp","date":"timestamp","src_ip":"source_ip","ip":"source_ip","client_ip":"source_ip","dst_ip":"destination_ip","dest_ip":"destination_ip","user":"username","account":"username","action":"event","activity":"event","event_type":"event","result":"status","outcome":"status"}

def normalise(row):
    clean = {}
    for key,value in row.items():
        if key is None: continue
        name = str(key).strip().lower().replace(" ","_")
        clean[ALIASES.get(name,name)] = "" if value is None else str(value).strip()
    for key in ("timestamp","source_ip","destination_ip","username","event","status","message"):
        clean.setdefault(key,"")
    return clean

def load_events(filename, content):
    suffix = filename.lower().rsplit(".",1)[-1] if "." in filename else ""
    text = content.decode("utf-8-sig", errors="replace")
    if suffix == "csv":
        rows = list(csv.DictReader(io.StringIO(text)))
    elif suffix == "json":
        data = json.loads(text)
        if isinstance(data,dict): data = data.get("events",data.get("records",[data]))
        if not isinstance(data,list): raise ValueError("JSON must contain an array of event objects.")
        rows = [x for x in data if isinstance(x,dict)]
    elif suffix == "jsonl":
        rows=[]
        for number,line in enumerate(text.splitlines(),1):
            if line.strip():
                try: rows.append(json.loads(line))
                except json.JSONDecodeError as exc: raise ValueError(f"Invalid JSON on line {number}.") from exc
    else:
        rows=[{"event":"log_entry","message":line.strip()} for line in text.splitlines() if line.strip()]
    return [normalise(row) for row in rows if isinstance(row,dict)]

def parse_timestamp(value):
    if not value: return ""
    candidate=str(value).strip().replace("Z","+00:00")
    try:
        parsed=datetime.fromisoformat(candidate)
        if parsed.tzinfo is None: parsed=parsed.replace(tzinfo=timezone.utc)
        return parsed.isoformat()
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S","%d/%b/%Y:%H:%M:%S","%Y/%m/%d %H:%M:%S"):
            try: return datetime.strptime(candidate,fmt).replace(tzinfo=timezone.utc).isoformat()
            except ValueError: pass
    return candidate
