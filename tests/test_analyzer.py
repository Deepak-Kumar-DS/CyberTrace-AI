from cybertrace.analyzer import analyze_events
from cybertrace.parsers import load_events

def test_repeated_failures_raise_high_severity():
    rows=[{"source_ip":"203.0.113.8","username":"alex","event":"login failed"} for _ in range(10)]
    result=analyze_events(rows)
    assert all(x["severity"]=="High" for x in result)

def test_json_aliases():
    rows=load_events("events.json",b'[{"src_ip":"8.8.8.8","user":"sam","action":"login failed"}]')
    assert rows[0]["source_ip"]=="8.8.8.8"
    assert rows[0]["username"]=="sam"

def test_plain_text():
    rows=load_events("server.log",b"Failed login from host")
    assert rows[0]["message"]=="Failed login from host"
