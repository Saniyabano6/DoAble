import os, uuid, pytest
if not os.getenv("TEST_DATABASE_URL"):
    pytest.skip("Set TEST_DATABASE_URL to a throwaway database", allow_module_level=True)
os.environ["DATABASE_URL"] = os.environ["TEST_DATABASE_URL"]
from fastapi.testclient import TestClient
from app import app
import push

def test_flow():
    with TestClient(app) as c:
        def auth(email, role):
            r = c.post("/api/signup", json={"name":"Test","email":uuid.uuid4().hex+email,"password":"password123","role":role})
            return {"Authorization": "Bearer " + r.json()["token"]}
        assert c.get("/").status_code == c.get("/app").status_code == 200
        assert c.post("/api/newsletter", json={"email":"a@b.in"}).status_code == 200
        assert "tasks" in c.get("/api/home").json()
        assert c.get("/explore").status_code == 200
        assert c.get("/api/home?limit=200").status_code == 200
        def auth(email):
            r = c.post("/api/signup", json={"name":"Test","email":uuid.uuid4().hex+email,"password":"password123"})
            return {"Authorization": "Bearer " + r.json()["token"]}
        cu, pr, other = auth("a@x.in"), auth("b@x.in"), auth("c@x.in")
        assert c.put("/api/profile", headers=pr, json={"city_id":1,"skills":[1,2]}).status_code == 200
        sent = []
        push.webpush = lambda *a, **k: sent.append(a)
        os.environ["VAPID_PRIVATE_KEY"] = "test"
        c.post("/api/subscribe", headers=pr, json={"endpoint":"https://fcm.googleapis.com/x/"+uuid.uuid4().hex})
        t = c.post("/api/tasks", headers=cu, json={"city_id":1,"category_id":2,"title":"Assignment help","budget":500}).json()["id"]
        assert sent and t in [j["id"] for j in c.get("/api/jobs", headers=pr).json()]
        assert c.post(f"/api/tasks/{t}/offers", headers=cu, json={"price":1}).status_code == 409
        for price in (500, 450):
            assert c.post(f"/api/tasks/{t}/offers", headers=pr, json={"price":price}).status_code == 200
        o = c.get("/api/mine", headers=cu).json()["posted"][0]["offers"][0]
        assert o["price"] == 450
        msg = f"/api/offers/{o['id']}/messages"
        assert c.post(msg, headers=cu, json={"body":"400?"}).status_code == 200
        assert c.get(msg, headers=other).status_code == 404
        assert c.post(f"/api/offers/{o['id']}/accept", headers=cu).status_code == 200
        for who, a in ((pr,"start"),(pr,"finish"),(cu,"confirm")):
            assert c.post(f"/api/tasks/{t}/{a}", headers=who).status_code == 200
        assert c.post(msg, headers=pr, json={"body":"hi"}).status_code == 409
