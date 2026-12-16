def run_triggers(client):
    client.get("/tier", params={"points": 100})
