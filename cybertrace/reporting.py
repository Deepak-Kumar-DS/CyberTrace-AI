from datetime import datetime, timezone

def build_report(events, source_name):
    counts=events.severity.value_counts().to_dict()
    lines=["# CyberTrace AI — Investigation Report","",f"- **Source:** `{source_name}`",f"- **Generated:** {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}",f"- **Events analyzed:** {len(events)}","","## Severity summary",""]
    for level in ("Critical","High","Medium","Low","Informational"): lines.append(f"- {level}: {int(counts.get(level,0))}")
    lines += ["","## Notable findings",""]
    notable=events[events.severity.isin(["Critical","High","Medium"])]
    if notable.empty: lines.append("No Critical, High, or Medium findings were produced by the configured rules.")
    for _,row in notable.iterrows():
        lines += [f"### {row['severity']} — {row['detection']}",f"- Time: {row.get('timestamp','')}",f"- Source IP: {row.get('source_ip','') or 'Not supplied'}",f"- User: {row.get('username','') or 'Not supplied'}",f"- Evidence: {row['evidence']}",""]
    lines += ["## Analyst notes","","Rule matches are leads for investigation, not proof of compromise. A lack of matches does not establish that a system is safe. Correlate with endpoint, identity and network evidence before taking action.","","Generated locally by CyberTrace AI."]
    return "\n".join(lines)
