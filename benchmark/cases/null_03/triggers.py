def run_triggers(client):
    client.get("/coupons/SAVE10")
    client.get("/coupons/NONE")
