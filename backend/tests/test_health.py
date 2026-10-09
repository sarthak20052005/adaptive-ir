def test_health_endpoint_returns_healthy(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert "timestamp" in body
    assert body["version"] == "1.0.0"


def test_health_endpoint_requires_no_authentication(client):
    """Health checks must stay reachable by infra probes without a token."""
    response = client.get("/api/health")
    assert response.status_code == 200


def test_openapi_schema_is_served(client):
    response = client.get("/openapi.json")

    assert response.status_code == 200
    paths = response.json()["paths"]
    assert "/api/health" in paths
    assert "/api/incidents/{incident_id}/analyze" in paths