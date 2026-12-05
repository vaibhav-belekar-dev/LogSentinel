from backend.app.services.evtx_parser import parse_evtx_xml

def test_parse_evtx_xml_4625():
    sample = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>4625</EventID>
        <Level>2</Level>
        <TimeCreated SystemTime="2026-12-05T14:00:00.000000Z"/>
        <Channel>Security</Channel>
        <Computer>WIN-LAB-01</Computer>
      </System>
      <EventData>
        <Data Name="TargetUserName">admin</Data>
        <Data Name="IpAddress">203.0.113.55</Data>
      </EventData>
    </Event>"""
    ev = parse_evtx_xml(sample)
    assert ev.platform == "windows"
    assert ev.original_event_id == 4625
    assert ev.event_type == "login_failure"
    assert ev.hostname == "WIN-LAB-01"