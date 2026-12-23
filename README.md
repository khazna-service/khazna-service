# khazna service

Backend for خزنة, the personal Telegram video saver.

POST /jobs {url} -> {job_id}; GET /jobs/{id} -> state, phase, pct, bytes.
The download runs with the owner's Telegram session and uploads into Saved Messages.

The session lives in a private state repo (or Upstash), because this host wipes its
filesystem on every sleep. /setup is the one-time login page and closes itself once a
session is stored.

Env vars: APP_TOKEN, STATE_KEY, GH_TOKEN + GH_STATE_REPO (or UPSTASH_REDIS_REST_URL/TOKEN).
