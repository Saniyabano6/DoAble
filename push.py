import os, json
from urllib.parse import urlparse
from pywebpush import webpush, WebPushException

HOSTS = ("fcm.googleapis.com", "push.services.mozilla.com", "web.push.apple.com", "notify.windows.com")

def allowed(url):
    u = urlparse(url)
    return u.scheme == "https" and any(u.hostname == h or (u.hostname or "").endswith("." + h) for h in HOSTS)

def notify_matches(connect, task_id):
    key = os.getenv("VAPID_PRIVATE_KEY")
    if not key: return
    with connect() as c:
        rows = c.execute("""SELECT s.endpoint,s.data,t.title,t.budget FROM tasks t
          JOIN profiles p ON p.city_id=t.city_id AND t.category_id=ANY(p.skills)
          JOIN users u ON u.id=p.user_id AND u.suspended=0 AND u.id!=t.customer_id
          JOIN subscriptions s ON s.user_id=u.id
          WHERE t.id=?""", (task_id,)).fetchall()
        for r in rows:
            try:
                webpush(json.loads(r["data"]), json.dumps({"title": "New job near you", "body": f"{r['title']} (₹{r['budget']})"}),
                        vapid_private_key=key, vapid_claims={"sub": "mailto:" + os.getenv("ADMIN_EMAIL", "admin@example.com")}, timeout=10)
            except WebPushException as e:
                if e.response is not None and e.response.status_code in (404, 410):
                    c.execute("DELETE FROM subscriptions WHERE endpoint=?", (r["endpoint"],))
            except Exception as e:
                print("Push failed:", type(e).__name__)
