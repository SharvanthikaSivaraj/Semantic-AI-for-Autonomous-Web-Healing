def run_triggers(client):
    for _ in range(10):
        client.get("/ping")
