def test_health(client):
    """Test that the application starts and serves the dashboard root."""
    response = client.get("/")
    assert response.status_code == 200
    assert "AgentWall Dashboard" in response.text or "<!DOCTYPE html>" in response.text

def test_login_success(client):
    """Test successful authentication."""
    response = client.post("/auth/login", json={"password": "test_admin"})
    assert response.status_code == 200
    assert "token" in response.json()

def test_login_failure(client):
    """Test failed authentication."""
    response = client.post("/auth/login", json={"password": "wrong_password"})
    assert response.status_code == 401

def test_metrics_endpoint(client):
    """Test that the Prometheus metrics endpoint is accessible."""
    response = client.get("/metrics")
    assert response.status_code == 200


def test_list_limits_are_bound_parameters():
    """get_sessions/get_violations pass LIMIT as a bound parameter and honour it."""
    from agentwall.audit.schema import init_db, get_sessions, get_violations
    from agentwall.audit.write_queue import DBWriteQueue
    init_db()  # the in-memory DB does not outlive an earlier TestClient
    for i in range(3):
        DBWriteQueue.get()._sync_write((f"limit_{i}", "a", f"c{i}", "bash", {}, "BLOCK", "r", {}, "",
                                        "test", 1.0, False, "test"))
    assert len(get_sessions(limit=2)) == 2
    assert len(get_violations(limit=1)) == 1
