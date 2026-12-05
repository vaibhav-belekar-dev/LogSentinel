from fastapi.testclient import TestClient
from backend.app.main import app

def test_websocket_connects():
    client = TestClient(app)
    with client.websocket_connect("/ws/events") as ws:
        ws.send_text("ping")