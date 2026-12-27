import os, hashlib, hmac, secrets, time, math
import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

SECRET = (os.getenv("SECRET_KEY") or secrets.token_hex(32)).encode()
app = FastAPI(title="Nearby")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cities(id SERIAL PRIMARY KEY,name TEXT UNIQUE,lat DOUBLE PRECISION,lng DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS categories(id SERIAL PRIMARY KEY,name TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,name TEXT,email TEXT UNIQUE,pw TEXT,
 role TEXT CHECK(role IN('customer','provider','admin')),suspended INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS providers(user_id INTEGER PRIMARY KEY REFERENCES users,city_id INT REFERENCES cities,
 category_id INT REFERENCES categories,bio TEXT,rate INT,lat DOUBLE PRECISION,lng DOUBLE PRECISION,radius DOUBLE PRECISION,verified INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS tasks(id SERIAL PRIMARY KEY,customer_id INT REFERENCES users,city_id INT REFERENCES cities,
 category_id INT REFERENCES categories,title TEXT,details TEXT,budget INT CHECK(budget>0),lat DOUBLE PRECISION,lng DOUBLE PRECISION,
 status TEXT DEFAULT 'open',provider_id INT REFERENCES users);
CREATE TABLE IF NOT EXISTS offers(id SERIAL PRIMARY KEY,task_id INT REFERENCES tasks,provider_id INT REFERENCES users,
 price INT CHECK(price>0),note TEXT,UNIQUE(task_id,provider_id));
"""

class Conn(psycopg.Connection):
    def execute(self, q, params=None, **kw):
        return super().execute(q.replace("?", "%s"), params, **kw)

def connect():
    return Conn.connect(os.environ["DATABASE_URL"], row_factory=dict_row, autocommit=True)

def db():
    with connect() as c:
        yield c

def hash_pw(p, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 200_000).hex()

def token(uid):
    body = f"{uid}.{int(time.time()) + 86400}"
    return body + "." + hmac.new(SECRET, body.encode(), "sha256").hexdigest()

def user(authorization: str = Header(""), c=Depends(db)):
    try:
        uid, exp, sig = authorization.removeprefix("Bearer ").split(".")
        good = hmac.new(SECRET, f"{uid}.{exp}".encode(), "sha256").hexdigest()
        assert hmac.compare_digest(sig, good) and int(exp) > time.time()
        u = c.execute("SELECT * FROM users WHERE id=? AND suspended=0", (uid,)).fetchone()
        assert u
        return u
    except Exception:
        raise HTTPException(401, "Please log in")

def role(r):
    def check(u=Depends(user)):
        if u["role"] != r: raise HTTPException(403, f"Only for {r}")
        return u
    return check

def km(a, b, c, d):
    a, b, c, d = map(math.radians, (a, b, c, d))
    h = math.sin((c-a)/2)**2 + math.cos(a)*math.cos(c)*math.sin((d-b)/2)**2
    return 12742 * math.asin(math.sqrt(h))

@app.on_event("startup")
def init():
    with connect() as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS postgis")
        for q in SCHEMA.split(";"):
            if q.strip(): c.execute(q)
        # Block Supabase's public Data API; this server connects as table owner.
        for t in ("cities","categories","users","providers","tasks","offers"):
            c.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        for city in (("Kanpur",26.4499,80.3319),("Lucknow",26.8467,80.9462)):
            c.execute("INSERT INTO cities(name,lat,lng) VALUES(?,?,?) ON CONFLICT DO NOTHING", city)
        for n in ("Education","Personal & urgent","Shopping & delivery","Professional","Household","Other"):
            c.execute("INSERT INTO categories(name) VALUES(?) ON CONFLICT DO NOTHING", (n,))
        email, pw = os.getenv("ADMIN_EMAIL"), os.getenv("ADMIN_PASSWORD")
        if email and pw:
            c.execute("INSERT INTO users(name,email,pw,role) VALUES('Admin',?,?,'admin') ON CONFLICT DO NOTHING", (email.lower(), hash_pw(pw)))

class Signup(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    email: str = Field(pattern=r"^\S+@\S+\.\S+$")
    password: str = Field(min_length=8)
    role: str = Field(pattern="^(customer|provider)$")
class Login(BaseModel):
    email: str
    password: str
class Geo(BaseModel):
    city_id: int
    category_id: int
    lat: float = Field(ge=-90, le=90)
    lng: float = Field(ge=-180, le=180)
class Profile(Geo):
    bio: str = Field(max_length=500)
    rate: int = Field(gt=0)
    radius: float = Field(gt=0, le=50)
class Task(Geo):
    title: str = Field(min_length=5, max_length=100)
    details: str = Field(max_length=2000)
    budget: int = Field(gt=0)
class Offer(BaseModel):
    price: int = Field(gt=0)
    note: str = Field("", max_length=300)

@app.get("/")
def home(): return FileResponse("static/index.html")

@app.get("/api/meta")
def meta(c=Depends(db)):
    return {t: [dict(r) for r in c.execute(f"SELECT * FROM {t}")] for t in ("cities","categories")}

@app.post("/api/signup")
def signup(s: Signup, c=Depends(db)):
    try:
        uid = c.execute("INSERT INTO users(name,email,pw,role) VALUES(?,?,?,?) RETURNING id",
            (s.name, s.email.lower(), hash_pw(s.password), s.role)).fetchone()["id"]
    except psycopg.errors.UniqueViolation: raise HTTPException(409, "Email already registered")
    return {"token": token(uid), "role": s.role}

attempts = {}
@app.post("/api/login")
def login(l: Login, c=Depends(db)):
    key = l.email.lower()
    recent = [t for t in attempts.get(key, []) if time.time()-t < 300]
    if len(recent) >= 5: raise HTTPException(429, "Too many attempts, wait 5 minutes")
    u = c.execute("SELECT * FROM users WHERE email=? AND suspended=0", (key,)).fetchone()
    if not u or not hmac.compare_digest(u["pw"], hash_pw(l.password, u["pw"].split("$")[0])):
        attempts[key] = recent + [time.time()]
        raise HTTPException(401, "Wrong email or password")
    return {"token": token(u["id"]), "role": u["role"]}

@app.put("/api/profile")
def profile(p: Profile, u=Depends(role("provider")), c=Depends(db)):
    c.execute("""INSERT INTO providers(user_id,city_id,category_id,bio,rate,lat,lng,radius) VALUES(?,?,?,?,?,?,?,?)
      ON CONFLICT(user_id) DO UPDATE SET city_id=excluded.city_id,category_id=excluded.category_id,bio=excluded.bio,
      rate=excluded.rate,lat=excluded.lat,lng=excluded.lng,radius=excluded.radius,verified=0""",
      (u["id"], p.city_id, p.category_id, p.bio, p.rate, p.lat, p.lng, p.radius))
    return {"ok": True}

@app.get("/api/providers")
def search(city_id: int, lat: float, lng: float, radius: float = 10, category_id: int | None = None, c=Depends(db)):
    rows = c.execute("""SELECT u.name,p.bio,p.rate,p.verified,p.category_id,
      ST_Distance(ST_MakePoint(p.lng,p.lat)::geography, ST_MakePoint(?,?)::geography)/1000 AS km
      FROM providers p JOIN users u ON u.id=p.user_id
      WHERE u.suspended=0 AND p.city_id=? ORDER BY km""", (lng, lat, city_id))
    return [{"name": r["name"], "bio": r["bio"], "rate": r["rate"], "verified": bool(r["verified"]), "km": round(r["km"], 1)}
            for r in rows if category_id in (None, r["category_id"]) and r["km"] <= radius]

@app.post("/api/tasks")
def post_task(t: Task, u=Depends(role("customer")), c=Depends(db)):
    return {"id": c.execute("""INSERT INTO tasks(customer_id,city_id,category_id,title,details,budget,lat,lng)
      VALUES(?,?,?,?,?,?,?,?) RETURNING id""", (u["id"],t.city_id,t.category_id,t.title,t.details,t.budget,t.lat,t.lng)).fetchone()["id"]}

def public(r):
    return {k: r[k] for k in ("id","title","details","budget","status")}

@app.get("/api/tasks")
def my_tasks(u=Depends(user), c=Depends(db)):
    if u["role"] == "customer":
        return [public(r) | {"offers": [dict(o) for o in c.execute(
            "SELECT o.id,o.price,o.note,u.name FROM offers o JOIN users u ON u.id=provider_id WHERE task_id=?", (r["id"],))]}
            for r in c.execute("SELECT * FROM tasks WHERE customer_id=?", (u["id"],))]
    p = c.execute("SELECT * FROM providers WHERE user_id=?", (u["id"],)).fetchone()
    if not p: return []
    rows = c.execute("""SELECT * FROM tasks WHERE provider_id=? OR
      (status IN('open','offers_received') AND city_id=? AND category_id=?)""", (u["id"], p["city_id"], p["category_id"]))
    return [public(r) for r in rows if r["provider_id"] == u["id"] or km(p["lat"],p["lng"],r["lat"],r["lng"]) <= p["radius"]]

@app.post("/api/tasks/{tid}/offers")
def offer(tid: int, o: Offer, u=Depends(role("provider")), c=Depends(db)):
    if tid not in [t["id"] for t in my_tasks(u, c) if t["status"] in ("open","offers_received")]:
        raise HTTPException(404, "Task not available to you")
    try: c.execute("INSERT INTO offers(task_id,provider_id,price,note) VALUES(?,?,?,?)", (tid,u["id"],o.price,o.note))
    except psycopg.errors.UniqueViolation: raise HTTPException(409, "You already sent an offer")
    c.execute("UPDATE tasks SET status='offers_received' WHERE id=?", (tid,))
    return {"ok": True}

@app.post("/api/offers/{oid}/accept")
def accept(oid: int, u=Depends(role("customer")), c=Depends(db)):
    o = c.execute("SELECT * FROM offers WHERE id=?", (oid,)).fetchone()
    n = o and c.execute("""UPDATE tasks SET status='confirmed',provider_id=? WHERE id=? AND customer_id=?
      AND status='offers_received'""", (o["provider_id"], o["task_id"], u["id"])).rowcount
    if not n: raise HTTPException(409, "Offer cannot be accepted")
    return {"ok": True}

# action: (allowed current statuses, new status, who)
MOVES = {"start": (["confirmed"], "in_progress", ["provider_id"]),
         "finish": (["in_progress"], "work_done", ["provider_id"]),
         "confirm": (["work_done"], "completed", ["customer_id"]),
         "cancel": (["open","offers_received","confirmed"], "cancelled", ["customer_id"]),
         "dispute": (["in_progress","work_done"], "disputed", ["customer_id","provider_id"])}

@app.post("/api/tasks/{tid}/{action}")
def move(tid: int, action: str, u=Depends(user), c=Depends(db)):
    t = c.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
    if action not in MOVES or not t: raise HTTPException(404, "Not found")
    froms, to, who = MOVES[action]
    if u["id"] not in [t[k] for k in who]: raise HTTPException(403, "Not your task")
    if t["status"] not in froms: raise HTTPException(409, f"Cannot {action} a {t['status']} task")
    c.execute("UPDATE tasks SET status=? WHERE id=?", (to, tid))
    return {"status": to}

@app.get("/api/admin/stats")
def stats(u=Depends(role("admin")), c=Depends(db)):
    return {"users": {r["role"]: r["n"] for r in c.execute("SELECT role,COUNT(*) AS n FROM users GROUP BY role")},
            "tasks": {r["status"]: r["n"] for r in c.execute("SELECT status,COUNT(*) AS n FROM tasks GROUP BY status")},
            "accounts": [dict(r) for r in c.execute("SELECT id,name,role,suspended FROM users")]}

@app.post("/api/admin/categories")
def add_category(name: str, u=Depends(role("admin")), c=Depends(db)):
    c.execute("INSERT INTO categories(name) VALUES(?) ON CONFLICT DO NOTHING", (name.strip(),)); return {"ok": True}

@app.post("/api/admin/users/{uid}/{action}")
def moderate(uid: int, action: str, u=Depends(role("admin")), c=Depends(db)):
    q = {"suspend": "UPDATE users SET suspended=1 WHERE id=? AND role!='admin'",
         "verify": "UPDATE providers SET verified=1 WHERE user_id=?"}.get(action)
    if not q or not c.execute(q, (uid,)).rowcount: raise HTTPException(404, "Nothing to update")
    return {"ok": True}