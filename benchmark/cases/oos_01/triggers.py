def run_triggers(client):
    client.get("/tax", params={"amount": 100})
