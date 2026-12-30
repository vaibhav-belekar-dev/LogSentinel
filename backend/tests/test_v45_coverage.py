from backend.app.main import app
def test_v45_routes():
    p = {getattr(r,'path','') for r in app.routes}
    assert '/api/v1/logs/auditd' in p
    assert '/api/v1/events/dedup' in p
    assert '/api/v1/rules/{rule_id}/toggle' in p
