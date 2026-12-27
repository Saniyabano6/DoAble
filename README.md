# Nearby (core MVP)
Run:
    pip install -r requirements.txt
    cp .env.example .env   # edit values
    uvicorn app:app --reload --env-file .env    (needs: pip install python-dotenv)
Open http://localhost:8000
Test: `pytest -q`
Deploy (Render): start command `uvicorn app:app --host 0.0.0.0 --port $PORT`; set env vars including DATABASE_URL.

## Not built yet
React/TypeScript UI, separate pages and legal pages, versioned migrations, chat, notifications/email, Razorpay, uploads, reviews, shopping list, payouts, refunds, commission, KYC.
The login rate limit is in memory (single process only). Not production ready.
