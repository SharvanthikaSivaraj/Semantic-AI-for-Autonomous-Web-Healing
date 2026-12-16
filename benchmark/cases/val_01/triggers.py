def run_triggers(client):
    client.post("/items", json={"name": "pen"})
    client.post("/items", json={})
