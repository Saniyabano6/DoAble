import os, hashlib, hmac, secrets, time, json
import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException, Header, Depends, BackgroundTasks
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from push import allowed, notify_matches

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
CREATE TABLE IF NOT EXISTS messages(id SERIAL PRIMARY KEY,task_id INT REFERENCES tasks,sender_id INT REFERENCES users,
 body TEXT,created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS profiles(user_id INT PRIMARY KEY REFERENCES users,city_id INT REFERENCES cities,
 skills INT[],bio TEXT,verified INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS subscribers(email TEXT PRIMARY KEY);
ALTER TABLE messages ADD COLUMN IF NOT EXISTS offer_id INT REFERENCES offers;
CREATE TABLE IF NOT EXISTS subscriptions(endpoint TEXT PRIMARY KEY,user_id INT REFERENCES users,data TEXT);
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
        if (u["role"] == "admin") != (r == "admin"): raise HTTPException(403, "Not allowed for this account")
        return u
    return check

@app.on_event("startup")
def init():
    with connect() as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS postgis")
        for q in SCHEMA.split(";"):
            if q.strip(): c.execute(q)
        # Block Supabase's public Data API; this server connects as table owner.
        for t in ("cities","categories","users","providers","tasks","offers","messages","subscriptions","profiles","subscribers"):
            c.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        for city in (("Kanpur",26.4499,80.3319),("Lucknow",26.8467,80.9462)):
            c.execute("INSERT INTO cities(name,lat,lng) VALUES(?,?,?) ON CONFLICT DO NOTHING", city)
        for n in ("Education","Personal & urgent","Shopping & delivery","Professional","Household","Other"):
            c.execute("INSERT INTO categories(name) VALUES(?) ON CONFLICT DO NOTHING", (n,))
        c.execute("INSERT INTO profiles SELECT user_id,city_id,ARRAY[category_id],bio,verified FROM providers ON CONFLICT DO NOTHING")
        email, pw = os.getenv("ADMIN_EMAIL"), os.getenv("ADMIN_PASSWORD")
        if email and pw:
            c.execute("INSERT INTO users(name,email,pw,role) VALUES('Admin',?,?,'admin') ON CONFLICT DO NOTHING", (email.lower(), hash_pw(pw)))

class Signup(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    email: str = Field(pattern=r"^\S+@\S+\.\S+$")
    password: str = Field(min_length=8)
class Login(BaseModel):
    email: str
    password: str
class Profile(BaseModel):
    city_id: int
    skills: list[int] = Field(min_length=1)
    bio: str = Field("", max_length=500)
class Task(BaseModel):
    city_id: int
    category_id: int
    title: str = Field(min_length=5, max_length=100)
    details: str = Field("", max_length=2000)
    budget: int = Field(gt=0)
class Offer(BaseModel):
    price: int = Field(gt=0)
    note: str = Field("", max_length=300)

@app.get("/")
def home(): return FileResponse("static/index.html")

@app.get("/sw.js")
def sw(): return FileResponse("static/sw.js", media_type="application/javascript")

@app.get("/manifest.json")
def manifest(): return FileResponse("static/manifest.json")

@app.get("/api/push-key")
def push_key(): return {"key": os.getenv("VAPID_PUBLIC_KEY", "")}

@app.post("/api/subscribe")
def subscribe(s: dict, u=Depends(role("member")), c=Depends(db)):
    url = str(s.get("endpoint", ""))
    if not allowed(url): raise HTTPException(400, "Unsupported push service")
    c.execute("""INSERT INTO subscriptions(endpoint,user_id,data) VALUES(?,?,?)
      ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,data=excluded.data""", (url, u["id"], json.dumps(s)))
    return {"ok": True}

@app.get("/explore")
def explore(): return FileResponse("static/explore.html")

@app.get("/style.css")
def style(): return FileResponse("static/style.css", media_type="text/css")

@app.get("/app")
def app_page(): return FileResponse("static/app.html")

class Subscriber(BaseModel):
    email: str = Field(pattern=r"^\S+@\S+\.\S+$", max_length=200)

@app.post("/api/newsletter")
def newsletter(s: Subscriber, c=Depends(db)):
    c.execute("INSERT INTO subscribers(email) VALUES(?) ON CONFLICT DO NOTHING", (s.email.lower(),))
    return {"ok": True}

@app.get("/api/home")
def home_data(limit: int = 6, c=Depends(db)):
    limit = max(1, min(limit, 200))
    tasks = c.execute("""SELECT t.title,t.budget,ci.name AS city,ca.name AS category,
      (SELECT COUNT(*) FROM offers o WHERE o.task_id=t.id) AS offers FROM tasks t
      JOIN cities ci ON ci.id=t.city_id JOIN categories ca ON ca.id=t.category_id
      WHERE t.status IN('open','offers_received') ORDER BY t.id DESC LIMIT ?""", (limit,)).fetchall()
    providers = c.execute("""SELECT u.name,p.bio,ci.name AS city,
      (SELECT string_agg(name, ', ') FROM categories WHERE id=ANY(p.skills)) AS skills
      FROM profiles p JOIN users u ON u.id=p.user_id JOIN cities ci ON ci.id=p.city_id
      WHERE p.verified=1 AND u.suspended=0 LIMIT ?""", (limit,)).fetchall()
    return {"tasks": tasks, "providers": providers}

@app.get("/api/meta")
def meta(c=Depends(db)):
    return {t: [dict(r) for r in c.execute(f"SELECT * FROM {t}")] for t in ("cities","categories")}

@app.post("/api/signup")
def signup(s: Signup, c=Depends(db)):
    try:
        uid = c.execute("INSERT INTO users(name,email,pw,role) VALUES(?,?,?,?) RETURNING id",
            (s.name, s.email.lower(), hash_pw(s.password), "customer")).fetchone()["id"]
    except psycopg.errors.UniqueViolation: raise HTTPException(409, "Email already registered")
    return {"token": token(uid), "role": "customer"}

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

@app.get("/api/profile")
def get_profile(u=Depends(user), c=Depends(db)):
    return c.execute("SELECT city_id,skills,bio FROM profiles WHERE user_id=?", (u["id"],)).fetchone() or {}

@app.put("/api/profile")
def profile(p: Profile, u=Depends(role("member")), c=Depends(db)):
    c.execute("""INSERT INTO profiles(user_id,city_id,skills,bio) VALUES(?,?,?,?) ON CONFLICT(user_id)
      DO UPDATE SET city_id=excluded.city_id,skills=excluded.skills,bio=excluded.bio,verified=0""",
      (u["id"], p.city_id, p.skills, p.bio))
    return {"ok": True}

@app.get("/api/providers")
def search(city_id: int, category_id: int, c=Depends(db)):
    return c.execute("""SELECT u.name,p.bio,p.verified FROM profiles p JOIN users u ON u.id=p.user_id
      WHERE u.suspended=0 AND p.city_id=? AND ?=ANY(p.skills)""", (city_id, category_id)).fetchall()

@app.post("/api/tasks")
def post_task(t: Task, bg: BackgroundTasks, u=Depends(role("member")), c=Depends(db)):
    tid = c.execute("""INSERT INTO tasks(customer_id,city_id,category_id,title,details,budget)
      VALUES(?,?,?,?,?,?) RETURNING id""", (u["id"],t.city_id,t.category_id,t.title,t.details,t.budget)).fetchone()["id"]
    bg.add_task(notify_matches, connect, tid)
    return {"id": tid}

JOB = """SELECT t.id,t.title,t.details,t.budget,t.status,t.city_id,t.category_id,ci.name AS city,ca.name AS category
  FROM tasks t JOIN cities ci ON ci.id=t.city_id JOIN categories ca ON ca.id=t.category_id """

@app.get("/api/jobs")
def jobs(u=Depends(role("member")), c=Depends(db)):
    return c.execute(JOB + """WHERE t.status IN('open','offers_received') AND t.customer_id!=?
      AND NOT EXISTS(SELECT 1 FROM offers o WHERE o.task_id=t.id AND o.provider_id=?) ORDER BY t.id DESC""",
      (u["id"], u["id"])).fetchall()

@app.get("/api/mine")
def mine(u=Depends(role("member")), c=Depends(db)):
    posted = c.execute(JOB + "WHERE t.customer_id=? ORDER BY t.id DESC", (u["id"],)).fetchall()
    for t in posted:
        t["offers"] = c.execute("""SELECT o.id,o.price,u.name,(t.provider_id=o.provider_id) AS hired FROM offers o
          JOIN users u ON u.id=o.provider_id JOIN tasks t ON t.id=o.task_id WHERE o.task_id=?""", (t["id"],)).fetchall()
    work = c.execute("""SELECT t.id,t.title,t.budget,t.status,o.id AS offer_id,o.price,(t.provider_id=?) AS hired
      FROM offers o JOIN tasks t ON t.id=o.task_id WHERE o.provider_id=? ORDER BY o.id DESC""", (u["id"],u["id"])).fetchall()
    return {"posted": posted, "work": work}

@app.post("/api/tasks/{tid}/offers")
def offer(tid: int, o: Offer, u=Depends(role("member")), c=Depends(db)):
    with c.transaction():
        n = c.execute("""UPDATE tasks SET status='offers_received' WHERE id=? AND customer_id!=?
          AND status IN('open','offers_received')""", (tid, u["id"])).rowcount
        if not n: raise HTTPException(409, "This job is not open to you")
        c.execute("""INSERT INTO offers(task_id,provider_id,price,note) VALUES(?,?,?,?)
          ON CONFLICT(task_id,provider_id) DO UPDATE SET price=excluded.price""", (tid,u["id"],o.price,o.note))
    return {"ok": True}

@app.post("/api/offers/{oid}/accept")
def accept(oid: int, u=Depends(role("member")), c=Depends(db)):
    o = c.execute("SELECT * FROM offers WHERE id=?", (oid,)).fetchone()
    n = o and c.execute("""UPDATE tasks SET status='confirmed',provider_id=? WHERE id=? AND customer_id=?
      AND status='offers_received'""", (o["provider_id"], o["task_id"], u["id"])).rowcount
    if not n: raise HTTPException(409, "Offer cannot be accepted")
    return {"ok": True}

class Message(BaseModel):
    body: str = Field(min_length=1, max_length=1000)

def chat(oid, u, c):
    o = c.execute("""SELECT o.provider_id,o.task_id,t.customer_id,t.status,t.provider_id AS hired
      FROM offers o JOIN tasks t ON t.id=o.task_id WHERE o.id=?""", (oid,)).fetchone()
    if not o or u["id"] not in (o["provider_id"], o["customer_id"]):
        raise HTTPException(404, "Chat not available")
    return o

@app.get("/api/offers/{oid}/messages")
def messages(oid: int, u=Depends(user), c=Depends(db)):
    chat(oid, u, c)
    rows = c.execute("""SELECT m.body,m.sender_id,u.name FROM messages m JOIN users u ON u.id=m.sender_id
      WHERE offer_id=? ORDER BY m.id""", (oid,))
    return [{"body": r["body"], "name": "You" if r["sender_id"] == u["id"] else r["name"]} for r in rows]

@app.post("/api/offers/{oid}/messages")
def send(oid: int, m: Message, u=Depends(user), c=Depends(db)):
    o = chat(oid, u, c)
    if o["status"] not in ("open","offers_received") and (o["hired"] != o["provider_id"] or o["status"] in ("completed","cancelled")):
        raise HTTPException(409, "This chat is closed")
    c.execute("INSERT INTO messages(task_id,offer_id,sender_id,body) VALUES(?,?,?,?)", (o["task_id"], oid, u["id"], m.body))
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
         "verify": "UPDATE profiles SET verified=1 WHERE user_id=?"}.get(action)
    if not q or not c.execute(q, (uid,)).rowcount: raise HTTPException(404, "Nothing to update")
    return {"ok": True}