def run_triggers(client):
    client.get("/users/1")
    client.get("/users/999")
