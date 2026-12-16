def run_triggers(client):
    client.get("/cfg/env")
    client.get("/cfg/missing")
