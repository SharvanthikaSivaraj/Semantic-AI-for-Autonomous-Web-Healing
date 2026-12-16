def run_triggers(client):
    client.get("/decode", params={"raw": "{}"})
    client.get("/decode", params={"raw": "{bad"})
