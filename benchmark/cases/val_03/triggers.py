def run_triggers(client):
    client.get("/divide", params={"a": 10, "b": 2})
    client.get("/divide", params={"a": 10, "b": 0})
