def run_triggers(client):
    client.get("/profiles/1/email")
    client.get("/profiles/42/email")
