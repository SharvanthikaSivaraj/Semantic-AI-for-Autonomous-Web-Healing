def run_triggers(client):
    client.post("/notes", params={"note": "one"})
    client.post("/notes", params={"note": "two"})
