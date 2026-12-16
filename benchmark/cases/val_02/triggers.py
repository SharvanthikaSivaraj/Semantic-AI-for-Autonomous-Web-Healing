def run_triggers(client):
    client.get("/qty", params={"raw": "5"})
    client.get("/qty", params={"raw": "abc"})
