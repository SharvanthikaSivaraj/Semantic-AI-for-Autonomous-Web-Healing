def run_triggers(client):
    for i in range(10):
        client.get(f"/echo/item{i}")
