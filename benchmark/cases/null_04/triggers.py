def run_triggers(client):
    client.get("/tags/1/len")
    client.get("/tags/99/len")
