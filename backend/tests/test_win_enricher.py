from backend.app.models.event import NormalizedEvent
from backend.app.services.win_enricher import enrich_windows_event

def test_enriches_windows_4625_and_extracts_user_ip():
    ev = NormalizedEvent(
        platform="windows",
        original_event_id=4625,
        message="An account failed to log on.",
        raw_event={"Message": "Account Name: vaibhav\nSource Network Address: 192.168.1.77"},
    )
    out = enrich_windows_event(ev)
    assert out.event_category == "authentication"
    assert out.event_type == "login_failure"
    assert out.severity == "medium"
    assert out.username == "vaibhav"
    assert out.source_ip == "192.168.1.77"