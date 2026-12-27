import os, uuid, pytest
if not os.getenv("TEST_DATABASE_URL"):
    pytest.skip("Set TEST_DATABASE_URL to a throwaway database", allow_module_level=True)
os.environ["DATABASE_URL"] = os.environ["TEST_DATABASE_URL"]
from fastapi.testclient import TestClient
from app import app

def test_flow():
    with TestClient(app) as c:
        def auth(email, role):
            r = c.post("/api/signup", json={"name":"Test","email":uuid.uuid4().hex+email,"password":"password123","role":role})
            return {"Authorization": "Bearer " + r.json()["token"]}
        cu, pr, other = auth("c@x.in","customer"), auth("p@x.in","provider"), auth("o@x.in","customer")
        geo = {"city_id":1,"category_id":1,"lat":26.45,"lng":80.33}
        assert c.put("/api/profile", headers=pr, json=geo|{"bio":"Tutor","rate":300,"radius":5}).status_code == 200
        assert len(c.get("/api/providers", params={"city_id":1,"lat":26.45,"lng":80.33}).json()) >= 1
        t = c.post("/api/tasks", headers=cu, json=geo|{"title":"Maths doubt","details":"","budget":500}).json()["id"]
        assert c.post(f"/api/tasks/{t}/offers", headers=pr, json={"price":450}).status_code == 200
        o = c.get("/api/tasks", headers=cu).json()[0]["offers"][0]["id"]
        assert c.post(f"/api/offers/{o}/accept", headers=other).status_code == 409
        assert c.post(f"/api/offers/{o}/accept", headers=cu).status_code == 200
        assert c.post(f"/api/tasks/{t}/confirm", headers=cu).status_code == 409
        for who, a in ((pr,"start"),(pr,"finish"),(cu,"confirm")):
            assert c.post(f"/api/tasks/{t}/{a}", headers=who).status_code == 200
        assert c.get("/api/admin/stats", headers=cu).status_code == 403