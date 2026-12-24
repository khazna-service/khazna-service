"""
خزنة — the download service.

One job at a time: the front end posts a t.me link, this service resolves it with Mo's
Telegram session, downloads the media to a temp file, uploads it to his Saved Messages,
deletes the temp file, and reports what happened. Nothing runs between presses.

Endpoints
  GET  /                 state page
  GET  /setup?k=KEY      one-time login page; 404 without the key, 410 once set up
  POST /setup/start      {api_id, api_hash, phone}          -> sends the Telegram code
  POST /setup/code       {token, code}                      -> done, or asks for 2FA
  POST /setup/password   {token, password}                  -> done
  POST /jobs             {url, mode}   (Bearer APP_TOKEN, or x-khazna-client) -> {job_id}
  GET  /file/{id}?k=KEY  streams the media straight to the browser
  GET  /jobs/{id}                                           -> state, phase, pct, bytes
  GET  /saved            (Bearer APP_TOKEN, or x-khazna-client) -> what is in Saved Messages
  GET  /health

The session lives outside this box (Upstash REST or a private GitHub file), because the
free host wipes its filesystem on every sleep, restart and deploy.
"""
import asyncio
import base64
import json
import hmac
import html as htmlmod
import os
import re
import secrets
import tempfile
import time
import uuid
from urllib.parse import urlsplit

import requests
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse

try:
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    from telethon.tl.types import PeerChannel, InputPeerChannel
    from telethon.errors import (
        SessionPasswordNeededError,
        PhoneCodeInvalidError,
        PhoneCodeExpiredError,
        PasswordHashInvalidError,
        FloodWaitError,
    )
    TELETHON = True
except Exception:  # pragma: no cover - lets the box boot even if deps are missing
    TELETHON = False

APP_TOKEN = os.environ.get("APP_TOKEN", "")
SETUP_KEY = os.environ.get("SETUP_KEY", "")      # one-time secret carried in the /setup link
CLIENT_KEY = os.environ.get("CLIENT_KEY", "")    # what the front end sends instead of the token
# A per-IP ceiling on new jobs. A person pressing the button once per link never
# reaches it; a stranger who found the URL stops at the first thirty. Answers
# 429 RATE_LIMITED and nothing else.
RATE_LIMIT_PER_HOUR = int(os.environ.get("RATE_LIMIT_PER_HOUR", "30") or "30")
RATE_WINDOW = 3600
RATE_HITS = {}          # ip -> [timestamps of recent jobs]
SLOT_WAIT = int(os.environ.get("SLOT_WAIT", "25") or "25")   # seconds to wait for a stream slot
APP_ORIGINS = [o.strip() for o in os.environ.get(
    "APP_ORIGINS", "https://khazna-5hj.pages.dev").split(",") if o.strip()]
MAX_BYTES = 2 * 1024 ** 3          # Telegram refuses bigger from a normal account
JOB_TIMEOUT = 15 * 60
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")

app = FastAPI(title="khazna")
app.add_middleware(
    CORSMiddleware,
    allow_origins=APP_ORIGINS,
    allow_origin_regex=r"https://([a-z0-9-]+\.)?khazna-5hj\.pages\.dev",
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
    # The page takes the proxy file with fetch-and-blob now, and a cross-origin
    # fetch can only read a header the response exposes. Without this the saved
    # file loses the service's own filename and falls back to the job title.
    expose_headers=["Content-Disposition"],
)

# ---------------------------------------------------------------- state store
class Store:
    """One key of durable state, on whichever backend is configured."""

    def __init__(self):
        self.redis_url = os.environ.get("UPSTASH_REDIS_REST_URL", "").rstrip("/")
        self.redis_tok = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "")
        self.gh_tok = os.environ.get("GH_TOKEN", "")
        self.gh_repo = os.environ.get("GH_STATE_REPO", "")
        self.gh_path = os.environ.get("GH_STATE_PATH", "session.enc")
        self.key = os.environ.get("STATE_KEY", "")

    def backend(self):
        if self.redis_url and self.redis_tok:
            return "upstash"
        if self.gh_tok and self.gh_repo:
            return "github"
        return "none"

    # -- encryption (Fernet when a key is configured)
    def _enc(self, value):
        if not self.key:
            return "plain:" + value
        from cryptography.fernet import Fernet
        k = base64.urlsafe_b64encode(self.key.encode()[:32].ljust(32, b"0"))
        return "fernet:" + Fernet(k).encrypt(value.encode()).decode()

    def _dec(self, blob):
        if blob.startswith("plain:"):
            return blob[6:]
        if blob.startswith("fernet:"):
            from cryptography.fernet import Fernet
            k = base64.urlsafe_b64encode(self.key.encode()[:32].ljust(32, b"0"))
            return Fernet(k).decrypt(blob[7:].encode()).decode()
        return blob

    # -- the file a key lives in, inside the state repo
    def _gh_path(self, key="session"):
        if not key or key == "session":
            return self.gh_path
        base = self.gh_path[:-4] if self.gh_path.endswith(".enc") else self.gh_path
        return f"{base}.{key}.enc"

    def get(self, key="session"):
        try:
            if self.backend() == "upstash":
                r = requests.get(
                    f"{self.redis_url}/get/{key}",
                    headers={"Authorization": f"Bearer {self.redis_tok}"},
                    timeout=10,
                )
                if r.status_code != 200:
                    return None
                raw = (r.json() or {}).get("result")
                if not raw:
                    return None
                return self._dec(raw)
            if self.backend() == "github":
                r = requests.get(
                    f"https://api.github.com/repos/{self.gh_repo}/contents/{self._gh_path(key)}",
                    headers={"Authorization": f"Bearer {self.gh_tok}",
                             "Accept": "application/vnd.github+json"},
                    timeout=10,
                )
                if r.status_code == 404:
                    return None
                r.raise_for_status()
                body = r.json()
                blob = base64.b64decode(body["content"]).decode()
                return self._dec(blob)
        except Exception:
            return None
        return None

    def set(self, value, key="session"):
        blob = self._enc(value)
        if self.backend() == "upstash":
            r = requests.post(
                f"{self.redis_url}/set/{key}",
                headers={"Authorization": f"Bearer {self.redis_tok}"},
                data=blob.encode(),
                timeout=10,
            )
            r.raise_for_status()
            return True
        if self.backend() == "github":
            url = f"https://api.github.com/repos/{self.gh_repo}/contents/{self._gh_path(key)}"
            hdr = {"Authorization": f"Bearer {self.gh_tok}",
                   "Accept": "application/vnd.github+json"}
            sha = None
            r = requests.get(url, headers=hdr, timeout=10)
            if r.status_code == 200:
                sha = r.json().get("sha")
            payload = {"message": "update session", "content": base64.b64encode(blob.encode()).decode()}
            if sha:
                payload["sha"] = sha
            r = requests.put(url, headers=hdr, json=payload, timeout=10)
            r.raise_for_status()
            return True
        raise RuntimeError("no state store configured")

    def clear(self, key="session"):
        if self.backend() == "upstash":
            requests.post(f"{self.redis_url}/set/{key}", data=b"", headers={
                "Authorization": f"Bearer {self.redis_tok}"}, timeout=10)


STORE = Store()
PENDING = {}       # setup_token -> {client, phone, hash, step, ts}
JOBS = {}          # job_id -> dict
JOB_SLOTS = asyncio.Semaphore(2)   # two at a time: one slow upload must not stall the queue
CLIENT = None      # shared TelegramClient for jobs


BACK_HOME = "https://khazna-5hj.pages.dev/"

# One plain Arabic line per failure, for a person who landed on the service
# origin in a browser. The JSON path keeps its codes for the app.
ERROR_TEXT = {
    "NO_JOB": "الوظيفة دي مش موجودة. غالبًا الخدمة اتعملهالها تحديث في النص، ارجع وجرّب تاني.",
    "NOT_SET_UP": "الحساب لسه مش متسجل على الخدمة.",
    "BUSY": "الوظيفة دي شغالة بالفعل.",
    "NO_MEDIA": "الرسالة دي مفيهاش ميديا، مجرد كلام.",
    "PHOTO": "الرسالة دي فيها صورة، مش فيديو.",    "ID_LINK": "اللينك ده فيه رقم قناة مش اسمها. افتح الرسالة في تيليجرام وانسخ اللينك من هناك.",
    "NOT_FOUND": "مش لاقي القناة دي. اتأكد من اللينك، ولو هو صح انسخه من تيليجرام تاني.",
    "PRIVATE": "الحساب مش عضو في القناة دي، أو القناة خاصة.",
    "FLOOD": "تيليجرام طالب نستنى شوية قبل ما نجرّب تاني.",
    "TOO_BIG": "الملف أكبر من 2 جيجا، وتيليجرام بيرفض الحجم ده من حساب عادي.",
    "TIMEOUT": "خد وقت أطول من المسموح.",
    "CANCELLED": "التحميل اتوقف.",
    "BAD_LINK": "ده مش لينك فيديو من تيليجرام.",
    "BAD_TOKEN": "الخدمة مش عارفة النسخة دي من التطبيق.",
    "UNSUPPORTED": "اللينك ده مش من موقع بنعرفه. خزنة بتاخد لينك تيليجرام، أو تيك توك، أو إكس، أو إنستجرام، أو فيسبوك.",
    "LOGIN_REQUIRED": "الموقع ده مش بيسلم الفيديو من غير تسجيل دخول. محتاج تدخل بحسابك الأول.",
    "RESOLVER_MISS": "الخدمة المجانية مردتش المرة دي، جرّب تاني بعد شوية.",
    "BLOCKED": "الموقع رفض الطلب من الخادم. جرّب تاني بعد شوية.",
    "SAVED_TELEGRAM_ONLY": "الحفظ في الرسائل المحفوظة لتيليجرام بس. المواقع التانية بتتحفظ على الجهاز.",
    "QUEUE_TIMEOUT": "فيه تحميل تاني شغال دلوقتي، والوظيفة دي مستنتش. جرّب تاني بعد شوية.",
    "NO_START": "المتصفح مقالش إنه بدأ التحميل. اضغط تاني على لينك.",
    "ERROR": "حصلت مشكلة مش متوقعة.",
}


def wants_html(request):
    return "text/html" in ((request.headers.get("accept") or "").lower())


def fail(request, code, status=400, detail=""):
    """A browser gets a page a person can read; the app gets its code and nothing
    else. Whatever went wrong stays in the server log: no exception text, no
    hostname, no traceback line ever reaches a caller."""
    if detail:
        print("fail %s (%s): %s" % (code, status, str(detail)[:300]), flush=True)
    if wants_html(request):
        line = ERROR_TEXT.get(code, ERROR_TEXT["ERROR"])
        body = ('<h1>خزنة</h1>'
                '<p>' + line + '</p>'
                '<p><a href="' + BACK_HOME + '">ارجع لخزنة</a></p>')
        return HTMLResponse(PAGE.format(title="خزنة", body=body), status_code=status)
    return JSONResponse({"ok": False, "code": code}, status_code=status)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    code = "BAD_TOKEN" if exc.status_code in (401, 403) else "ERROR"
    return fail(request, code, exc.status_code, "http %s %s" % (exc.status_code, exc.detail))


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    return fail(request, "ERROR", 422, "validation: %s" % (str(exc)[:200],))


@app.exception_handler(Exception)
async def any_error(request: Request, exc: Exception):
    print("unhandled %s: %s" % (type(exc).__name__, str(exc)[:200]), flush=True)
    return fail(request, "ERROR", 500, "%s: %s" % (type(exc).__name__, str(exc)[:200]))


def client_ip(request):
    """Render puts Cloudflare in front of the service; the real caller is the
    address Cloudflare names, then the first hop of the forwarded chain."""
    for h in ("cf-connecting-ip", "x-real-ip"):
        v = (request.headers.get(h) or "").strip()
        if v:
            return v
    xff = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if xff:
        return xff
    return request.client.host if request.client else "unknown"


def rate_ok(ip):
    """True while this caller is under the hourly ceiling for new jobs."""
    now = time.time()
    if len(RATE_HITS) > 5000:
        for k2 in [k3 for k3, v3 in RATE_HITS.items() if not v3 or now - v3[-1] > RATE_WINDOW]:
            RATE_HITS.pop(k2, None)
    hits = RATE_HITS.setdefault(ip, [])
    hits[:] = [t for t in hits if now - t < RATE_WINDOW]
    if len(hits) >= RATE_LIMIT_PER_HOUR:
        return False
    hits.append(now)
    return True


def auth(authorization: str = Header(default=""),
         client: str = Header(default="", alias="x-khazna-client")):
    """Two callers: the front end (client key, may only queue and read a job)
    and anything server-side (Bearer APP_TOKEN)."""
    if client and CLIENT_KEY and hmac.compare_digest(client, CLIENT_KEY):
        return True
    if not APP_TOKEN:
        return True
    if not authorization or not hmac.compare_digest(authorization, f"Bearer {APP_TOKEN}"):
        raise HTTPException(status_code=401, detail="bad token")
    return True


def setup_key_ok(k: str) -> bool:
    """The /setup page is only reachable through the link with the key in it."""
    if not SETUP_KEY:
        return True
    return bool(k) and hmac.compare_digest(str(k), SETUP_KEY)


def setup_done():
    return bool(STORE.get())


# ---------------------------------------------------------------- health + home
@app.get("/health")
async def health(request: Request, authorization: str = Header(default=""),
                 client: str = Header(default="", alias="x-khazna-client")):
    """Anyone may ask whether the service is up, and gets that and nothing else:
    where the session lives is nobody's business but the app's. The full answer
    needs the same code every other call needs."""
    known = False
    try:
        if client and CLIENT_KEY and hmac.compare_digest(client, CLIENT_KEY):
            known = True
        elif authorization and APP_TOKEN and hmac.compare_digest(
                authorization, "Bearer " + APP_TOKEN):
            known = True
    except Exception:
        known = False
    if not known:
        return {"ok": True}
    return {
        "ok": True,
        "telethon": TELETHON,
        "setup": setup_done(),
        "service": "khazna",
    }


@app.get("/", response_class=HTMLResponse)
async def home():
    done = setup_done()
    state = "الحساب متوصل." if done else "الحساب مش متوصل لسه."
    link = ""
    return HTMLResponse(PAGE.format(title="خزنة", body=f"<h1>خزنة</h1><p>{state}</p>{link}"))


# ---------------------------------------------------------------- setup page
@app.get("/setup", response_class=HTMLResponse)
async def setup_page(k: str = ""):
    if not setup_key_ok(k):
        return HTMLResponse(PAGE.format(
            title="404",
            body="<h1>مش موجود</h1><p>الصفحة دي مش هنا.</p>"), status_code=404)
    if setup_done():
        return HTMLResponse(PAGE.format(
            title="خزنة",
            body="<h1>خلصت خلاص</h1><p>الحساب متوصل. الصفحة دي مقفولة.</p>"),
            status_code=410)
    if not TELETHON:
        return HTMLResponse(PAGE.format(
            title="خزنة", body="<h1>ناقص مكتبة</h1><p>telethon مش متثبت على الخدمة.</p>"),
            status_code=500)
    return HTMLResponse(SETUP_HTML)


@app.post("/setup/start")
async def setup_start(request: Request, k: str = ""):
    if not setup_key_ok(k):
        raise HTTPException(status_code=404, detail="not found")
    if setup_done():
        raise HTTPException(410, "already set up")
    if not TELETHON:
        raise HTTPException(500, "telethon missing")
    data = await request.json()
    api_id = str(data.get("api_id", "")).strip()
    api_hash = str(data.get("api_hash", "")).strip()
    phone = str(data.get("phone", "")).strip()
    phone = re.sub(r"[\s()\-]", "", phone)
    if phone.startswith("00"):
        phone = "+" + phone[2:]
    elif phone and not phone.startswith("+"):
        phone = "+" + phone
    if not api_id.isdigit():
        return JSONResponse({"ok": False, "error": "BAD_API_ID",
                             "message": "api_id أرقام بس، زي 1234567 - من my.telegram.org"},
                            status_code=400)
    if len(api_hash) < 20:
        return JSONResponse({"ok": False, "error": "BAD_API_HASH",
                             "message": "api_hash 32 حرف. انسخه كامل من my.telegram.org"},
                            status_code=400)
    if len(phone) < 8 or not phone.startswith("+"):
        return JSONResponse({"ok": False, "error": "BAD_PHONE",
                             "message": "الرقم بكود البلد، زي +201019320833"},
                            status_code=400)
    client = TelegramClient(StringSession(), int(api_id), api_hash)
    try:
        await client.connect()
        sent = await client.send_code_request(phone)
    except FloodWaitError as e:
        return JSONResponse({"ok": False, "error": "FLOOD", "message": f"استنى {e.seconds} ثانية"},
                            status_code=429)
    except Exception as e:
        return JSONResponse({"ok": False, "error": "SEND_FAILED", "message": str(e)[:200]},
                            status_code=400)
    token = uuid.uuid4().hex
    PENDING[token] = {"client": client, "phone": phone,
                      "hash": sent.phone_code_hash, "step": "code", "ts": time.time()}
    return {"ok": True, "token": token, "step": "code"}


@app.post("/setup/code")
async def setup_code(request: Request, k: str = ""):
    if not setup_key_ok(k):
        raise HTTPException(status_code=404, detail="not found")
    data = await request.json()
    st = PENDING.get(str(data.get("token", "")))
    if not st:
        return JSONResponse({"ok": False, "error": "NO_SESSION",
                             "message": "الصفحة باظت، ابدأ من الأول"}, status_code=400)
    try:
        await st["client"].sign_in(st["phone"], code=str(data.get("code", "")).strip(),
                                   phone_code_hash=st["hash"])
    except SessionPasswordNeededError:
        st["step"] = "password"
        return {"ok": True, "step": "password"}
    except PhoneCodeInvalidError:
        return JSONResponse({"ok": False, "error": "BAD_CODE", "message": "الكود غلط"},
                            status_code=400)
    except PhoneCodeExpiredError:
        return JSONResponse({"ok": False, "error": "EXPIRED", "message": "الكود خلص، ابدأ من الأول"},
                            status_code=400)
    except Exception as e:
        return JSONResponse({"ok": False, "error": "CODE_FAILED", "message": str(e)[:200]},
                            status_code=400)
    return await finish_setup(st)


@app.post("/setup/password")
async def setup_password(request: Request, k: str = ""):
    if not setup_key_ok(k):
        raise HTTPException(status_code=404, detail="not found")
    data = await request.json()
    st = PENDING.get(str(data.get("token", "")))
    if not st:
        return JSONResponse({"ok": False, "error": "NO_SESSION",
                             "message": "الصفحة باظت، ابدأ من الأول"}, status_code=400)
    try:
        await st["client"].sign_in(password=str(data.get("password", "")))
    except PasswordHashInvalidError:
        return JSONResponse({"ok": False, "error": "BAD_PASSWORD",
                             "message": "الباسورد غلط"}, status_code=400)
    except Exception as e:
        return JSONResponse({"ok": False, "error": "PASSWORD_FAILED", "message": str(e)[:200]},
                            status_code=400)
    return await finish_setup(st)


async def finish_setup(st):
    session = st["client"].session.save()
    try:
        STORE.set(str(st["client"].api_id), "api_id")
        STORE.set(str(st["client"].api_hash), "api_hash")
        STORE.set(session)          # the session goes last: it is the one that must survive
    except Exception as e:
        return JSONResponse({"ok": False, "error": "STORE_FAILED",
                             "message": f"مقدرتش أحفظ الجلسة: {str(e)[:120]}"}, status_code=500)
    try:
        me = await st["client"].get_me()
        who = (me.first_name or "") + (" @" + me.username if me.username else "")
    except Exception:
        who = ""
    await st["client"].disconnect()
    for k, v in list(PENDING.items()):
        if v is st:
            PENDING.pop(k, None)
    return {"ok": True, "step": "done", "account": who}


# ---------------------------------------------------------------- jobs
LINK = re.compile(r"^https?://t\.me/(?:c/)?([A-Za-z0-9_]+)/(\d+)/?(?:\?.*)?$", re.I)

# The social sites: each one is resolved to a real media URL, then streamed the
# same way a Telegram file is. Nothing is fetched in full on the server.
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
SOCIAL = [
    ("tiktok", re.compile(r"^https?://(?:www\.|m\.)?tiktok\.com/", re.I)),
    ("x", re.compile(r"^https?://(?:www\.|mobile\.)?(?:x|twitter)\.com/", re.I)),
    ("instagram", re.compile(r"^https?://(?:www\.)?instagram\.com/", re.I)),
    ("facebook", re.compile(r"^https?://(?:www\.|m\.|mbasic\.|mobile\.)?(?:facebook\.com|fb\.watch)/", re.I)),
]

# Instagram and Facebook will not hand a post to a plain logged-out fetch, but both
# still serve their own embed pages to anyone: instagram's /embed/ and facebook's
# video plugin. Those pages carry the real media URL. Nothing is signed in and
# nothing is defeated: it is the page any anonymous visitor's browser loads.
BOT_UA = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
# Instagram decides by caller which embed it hands over: a crawler gets the page
# with the media in it, a plain server gets the empty shell. Which one it treats us
# as depends on the user agent it sees, so try the ones that carry the media.
CRAWLER_UAS = [
    BOT_UA,
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Twitterbot/1.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
]


def social_site(url):
    for name, rx in SOCIAL:
        if rx.match(url):
            return name
    return None


def http_get(url, **kw):
    headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}
    headers.update(kw.pop("headers", {}) or {})
    kw.setdefault("timeout", 25)
    return requests.get(url, headers=headers, **kw)


LOGIN_MARKERS = (
    "log in to continue", "log in to see", "loginform", "please log in",
    "you must log in", "accounts/login", "sign in to continue",
    "log into instagram", "log in to instagram",
)


def login_marker(text):
    """True only when the page the site served is a sign-in page. Anything else
    that went wrong is a miss, not a reason to tell Mo to sign in."""
    low = (text or "")[:400000].lower()
    return any(m in low for m in LOGIN_MARKERS)


def usable_media_url(u):
    """A resolver that answers with a mangled host must not become a download.
    freeapi.pro has handed back "https://snapsave.app&dl=1" for a live reel, and
    fetching that fails DNS every time, so the URL is checked before it is used."""
    if not isinstance(u, str) or not u.lower().startswith(("http://", "https://")):
        return False
    try:
        parts = urlsplit(u)
        host = parts.hostname or ""
    except Exception:
        return False
    if not parts.netloc or "." not in host or "&" in host or " " in host:
        return False
    return True


def freeapi_resolve(url, site, attempts=2, gap=1.5):
    """A free public resolver reads the post for us and hands back a URL on its own
    CDN, which this host can fetch even when the platform refuses it directly.
    It only ever sees the public post URL - never a t.me link, never anything
    from Mo's account. It misses now and then, and the same link answered fine
    forty-five seconds later, so a miss gets one more try before it is believed."""
    for attempt in range(1, max(1, attempts) + 1):
        if attempt > 1:
            time.sleep(gap)
        try:
            fu = "https://freeapi.pro/api/alldl?url=" + requests.utils.quote(url, safe="")
            fg = http_get(fu, timeout=10)
            print("social %s freeapi attempt %d -> %s %d bytes" % (
                site, attempt, fg.status_code, len(fg.content or b"")), flush=True)
            if fg.status_code == 200:
                mi = (fg.json() or {}).get("mediaInfo") or {}
                video = mi.get("videoUrl")
                if isinstance(video, str) and video.startswith("http"):
                    if usable_media_url(video):
                        print("social %s freeapi videoUrl %s" % (site, video[:80]), flush=True)
                        return video, site + ".mp4"
                    # the post was found but the video URL it gave is broken: a
                    # thumbnail is not the video, so this counts as no answer
                    print("social %s freeapi handed back an unusable video url: %r" % (
                        site, video[:70]), flush=True)
                    continue
                thumb = mi.get("thumbnail")
                if isinstance(thumb, str) and usable_media_url(thumb):
                    print("social %s freeapi thumbnail %s" % (site, thumb[:80]), flush=True)
                    return thumb, site + ".jpg"
        except Exception as e:
            print("social %s freeapi attempt %d failed: %s" % (
                site, attempt, str(e)[:80]), flush=True)
    return None


COBALT = "https://co.otomir23.me"


def cobalt_resolve(url, site):
    """A public cobalt instance answers with a plain CDN url for the same post.
    It is a different service on a different address, so it covers the day the
    first resolver is down, throttling us, or hands back a broken link."""
    try:
        r = requests.post(COBALT + "/", json={"url": url},
                          headers={"Accept": "application/json",
                                   "Content-Type": "application/json",
                                   "User-Agent": UA}, timeout=15)
        if r.status_code != 200:
            print("social %s cobalt -> %s" % (site, r.status_code), flush=True)
            return None
        d = r.json() or {}
        st = d.get("status")
        u = d.get("url")
        if st in ("redirect", "tunnel") and usable_media_url(u):
            print("social %s cobalt %s %s" % (site, st, u[:80]), flush=True)
            low = u.lower()
            ext = ".jpg" if (".jpg" in low or ".jpeg" in low or "image" in low) else ".mp4"
            return u, site + ext
        print("social %s cobalt said %r" % (site, str(st)[:40]), flush=True)
    except Exception as e:
        print("social %s cobalt failed: %s" % (site, str(e)[:80]), flush=True)
    return None


def tikwm_resolve(url):
    """tikwm reads TikTok posts and hands back a real file url."""
    try:
        r = http_get("https://www.tikwm.com/api/", params={"url": url, "hd": 1}, timeout=15)
        d = r.json() or {}
        data = d.get("data") or {}
        for key in ("hdplay", "play", "wmplay"):
            u = data.get(key)
            if isinstance(u, str) and u.startswith("/"):
                u = "https://www.tikwm.com" + u
            if usable_media_url(u):
                print("social tiktok tikwm %s" % (u[:80],), flush=True)
                return u, "tiktok.mp4"
        print("social tiktok tikwm said %r" % (str(d.get("msg"))[:40],), flush=True)
    except Exception as e:
        print("social tiktok tikwm failed: %s" % (str(e)[:80]), flush=True)
    return None


def resolver_chain(url, site):
    """Every free resolver we have, in order. The first real media url wins, and
    only when all of them fail is the post called a miss.

    The order is the order they answer in, measured on live posts. For facebook
    and instagram cobalt answers in about a second, and freeapi can sit on its
    own eight-second read timeout before retrying: freeapi first meant a source
    url landing at ten to thirteen seconds, after the page had already started
    the proxy, so the download was correct and cost the host exactly the
    bandwidth this was meant to save. Both cobalt answers were checked to be
    real files (206 on a one-byte range, the full size behind it) and to allow
    the page's origin (access-control-allow-origin: *). freeapi stays behind
    cobalt: a resolver that is slow today is still a resolver that answers."""
    if site in ("facebook", "instagram"):
        hit = cobalt_resolve(url, site)
        if hit:
            return hit
        hit = freeapi_resolve(url, site, attempts=2, gap=1.2)
        if hit:
            return hit
        return None
    hit = freeapi_resolve(url, site, attempts=2, gap=1.2)
    if hit:
        return hit
    hit = cobalt_resolve(url, site)
    if hit:
        return hit
    if site == "tiktok":
        hit = tikwm_resolve(url)
        if hit:
            return hit
    return None


FB_SHORT = re.compile(r"^https?://(?:www\.)?(?:fb\.watch|fb\.gg)/", re.I)
FB_HOST = re.compile(r"^https?://(?:www\.|m\.|mbasic\.|mobile\.|web\.)?facebook\.com", re.I)


def normalize_social_url(site, url):
    """He copies links from Chrome on Android, so m., mbasic. and fb.watch are his
    normal case. Those forms answer 403 to the plugin route; the desktop host is
    the one that answers."""
    if site != "facebook":
        return url
    u = (url or "").strip()
    if FB_SHORT.match(u) or "/share/" in u:
        try:
            r = requests.get(u, headers={"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"},
                             timeout=20, allow_redirects=True)
            if r.url and "facebook.com" in r.url:
                print("social facebook short link -> %s" % (r.url[:140],), flush=True)
                u = r.url
        except Exception as e:
            print("social facebook short link failed: %s" % (str(e)[:100],), flush=True)
    if FB_HOST.match(u):
        u = "https://www.facebook.com" + (re.sub(FB_HOST, "", u) or "/")
    print("social facebook normalised -> %s" % (u[:140],), flush=True)
    return u


def resolve_social(site, url, job=None):
    """Find the real media URL for a post, or raise a JobError that says why not."""
    url = normalize_social_url(site, url)
    got = None
    if site == "tiktok":
        try:
            sess = requests.Session()
            sess.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"})
            got = sess.get(url, timeout=25, allow_redirects=True)
            if job is not None:
                job["_sess"] = sess
            print("social %s fetch %s -> %s %s %d bytes final=%s" % (
                site, url[:80], got.status_code, got.headers.get("content-type"),
                len(got.content or b""), got.url[:100]), flush=True)
        except Exception as e:
            print("social %s fetch failed: %s" % (site, str(e)[:120]), flush=True)
        if got is not None:
            if got.status_code in (404, 410):
                raise JobError("NOT_FOUND", "tiktok answered %s" % got.status_code)
            if got.status_code == 200:
                body = got.text[:3_000_000]
                for pat in (r'"downloadAddr":"(https:[^"]+)"', r'"playAddr":"(https:[^"]+)"',
                            r'"contentUrl":"(https:[^"]+)"', r'"play_addr":\{"uri":"([^"]+)"\}'):
                    m2 = re.search(pat, body)
                    if m2:
                        u = m2.group(1).replace("\\u002F", "/").replace("\\/", "/")
                        if usable_media_url(u):
                            print("social tiktok media %s" % (u[:90],), flush=True)
                            return u, "tiktok.mp4"
                if "captcha" in body.lower() and len(body) < 20000:
                    raise JobError("BLOCKED", "tiktok captcha")
                print("social tiktok: no playAddr in %d bytes" % (len(body),), flush=True)
        # One video in five came back NOT_FOUND while it was alive and public, so a
        # second method gets a turn before the link is called gone.
        second = resolver_chain(url, "tiktok")
        if second:
            return second
        if got is not None and got.status_code not in (200, 404, 410):
            raise JobError("BLOCKED", "tiktok answered %s" % got.status_code)
        if got is not None and "captcha" in (got.text[:200000] or "").lower():
            # the page came back but it is a check page, not the video
            raise JobError("BLOCKED", "tiktok served a check page for a live video")
        raise JobError("NOT_FOUND", "tiktok: both methods found nothing")
    if site == "x":
        m2 = re.search(r"/status(?:es)?/(\d+)", url)
        if not m2:
            raise JobError("UNSUPPORTED")
        # x answers a logged-out fetch with a script shell, and its own syndication
        # endpoint refuses us, so ask the public mirror for the post's media list
        r = http_get("https://api.fxtwitter.com/i/status/%s" % m2.group(1))
        if r.status_code == 404:
            raise JobError("NOT_FOUND")
        if r.status_code != 200:
            raise JobError("LOGIN_REQUIRED")
        try:
            d = r.json()
        except Exception:
            raise JobError("LOGIN_REQUIRED")
        t = d.get("tweet") or {}
        media = t.get("media") or {}
        best, best_area = None, -1
        for v in (media.get("videos") or []):
            if v.get("type") != "video" or not v.get("url"):
                continue
            area = int(v.get("width") or 0) * int(v.get("height") or 0)
            if area > best_area:
                best, best_area = v["url"], area
        if best:
            print("social x video %s" % (best[:90],), flush=True)
            return best, "x.mp4"
        for ph in (media.get("photos") or []):
            if ph.get("url"):
                print("social x photo %s" % (ph["url"][:90],), flush=True)
                return ph["url"], "x.jpg"
        if media.get("mosaic") or media.get("all"):
            raise JobError("NO_MEDIA")
        raise JobError("NO_MEDIA")
    if site in ("instagram", "facebook"):
        hit = resolver_chain(url, site)
        if hit:
            return hit
    if site == "instagram":
        m2 = re.search(r"instagram\.com/(?:[^/]+/)?(p|reel|reels|tv)/([A-Za-z0-9_-]+)", url)
        if not m2:
            raise JobError("UNSUPPORTED")
        kind = "p" if m2.group(1) == "p" else "reel"
        embed = "https://www.instagram.com/%s/%s/embed/captioned/" % (kind, m2.group(2))
        last = None
        login_wall = False
        for pos, ua in enumerate(CRAWLER_UAS):
            isess = requests.Session()
            isess.headers.update({"User-Agent": ua, "Accept-Language": "en-US,en;q=0.9"})
            got = isess.get(embed, timeout=15, allow_redirects=False)
            if job is not None:
                job["_sess"] = isess
            last = got.status_code
            # The only unambiguous "you must sign in" from Instagram is its own
            # redirect to the login page. A page that loads and carries no media
            # is Instagram declining this host for a moment, which is a miss.
            where = (got.headers.get("location") or "").lower()
            if 300 <= got.status_code < 400:
                print("social instagram embed %s ua=%s -> %s %s" % (
                    m2.group(2), ua[:20], got.status_code, where[:80]), flush=True)
                if "login" in where or "checkpoint" in where:
                    login_wall = True
                continue
            text = got.text.replace("\\/", "/").replace('\\"', '"')
            hit = None
            for key, name in (("video_url", "instagram.mp4"), ("display_url", "instagram.jpg")):
                mm = re.search(r'"' + key + r'":"(https:[^"]+)"', text)
                if mm:
                    hit = (mm.group(1), name)
                    break
            print("social instagram embed %s ua=%s -> %s %d bytes media=%s" % (
                m2.group(2), ua[:24], got.status_code, len(got.content or b""),
                bool(hit)), flush=True)
            if hit:
                print("social instagram media %s" % (hit[0][:90],), flush=True)
                return hit[0], hit[1]
            if got.status_code in (404, 410):
                raise JobError("NOT_FOUND")
        # Instagram never says "this post needs a login" in a way this host can
        # trust: when it is throttling an address it redirects every embed to its
        # login page, so that redirect is a miss here, not a sign-in wall.
        raise JobError("RESOLVER_MISS",
                       "instagram: login_wall=%s last=%s" % (login_wall, last))
    if site == "facebook":
        enc = requests.utils.quote(url, safe="")
        fsess = requests.Session()
        fsess.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"})
        got = fsess.get("https://www.facebook.com/plugins/video.php?href=%s&show_text=false" % enc,
                        timeout=25)
        if job is not None:
            job["_sess"] = fsess
        print("social facebook plugin -> %s %d bytes" % (
            got.status_code, len(got.content or b"")), flush=True)
        if got.status_code in (404, 410):
            raise JobError("NOT_FOUND")
        text = got.text.replace("\\/", "/").replace('\\"', '"')
        if got.status_code != 200:
            raise JobError("LOGIN_REQUIRED" if (got.status_code in (401, 403) or login_marker(text))
                           else "RESOLVER_MISS",
                           "facebook plugin answered %s" % got.status_code)
        for mm in re.finditer(r'(https://[^"\s<>\\]+?\.mp4[^"\s<>\\]*)', text):
            u = htmlmod.unescape(mm.group(1))
            if "static.xx.fbcdn" in u:
                continue
            print("social facebook media %s" % (u[:90],), flush=True)
            return u, "facebook.mp4"
        raise JobError("LOGIN_REQUIRED" if login_marker(text) else "RESOLVER_MISS",
                       "facebook: no media in the plugin page")
    raise JobError("UNSUPPORTED")


@app.post("/jobs")
async def create_job(request: Request, authorization: str = Header(default=""),
                     client: str = Header(default="", alias="x-khazna-client")):
    auth(authorization, client)
    if not rate_ok(client_ip(request)):
        return fail(request, "RATE_LIMITED", 429, "over %s jobs/hour" % RATE_LIMIT_PER_HOUR)
    try:
        data = await request.json()
    except Exception:
        data = None
    if not isinstance(data, dict):
        return fail(request, "UNSUPPORTED", 400, "body is not a json object")
    url = str(data.get("url", "")).strip()
    m = LINK.match(url)
    site = None if m else social_site(url)
    if not m and not site:
        return fail(request, "UNSUPPORTED", 400)
    if not setup_done():
        return fail(request, "NOT_SET_UP", 409)
    if len(JOBS) > 200:
        cut = time.time() - 3600
        for jid in [k2 for k2, j2 in JOBS.items()
                    if j2.get("state") in ("done", "failed") and j2.get("created", 0) < cut]:
            JOBS.pop(jid, None)
    job_id = uuid.uuid4().hex[:12]
    mode = str(data.get("mode", "device"))
    JOBS[job_id] = {"id": job_id, "state": "queued", "phase": "queued", "pct": 0,
                    "bytes": None, "title": None, "error": None, "url": url,
                    "site": site,
                    "chan": m.group(1) if m else None,
                    "msg_id": int(m.group(2)) if m else None,
                    "private": "/c/" in url, "mode": mode, "sent": 0,
                    "ticket": secrets.token_urlsafe(24),
                    "created": time.time()}
    if site and mode != "saved":
        # Resolve in the background: when the page has the CDN url it fetches the
        # file itself, and none of those bytes cross this host.
        asyncio.create_task(prepare_direct(job_id))
    if mode == "saved" and m:
        asyncio.create_task(run_job(job_id, m.group(1), int(m.group(2)), "/c/" in url))
        asyncio.create_task(start_watchdog(job_id, 25, "QUEUE_TIMEOUT"))
        return {"ok": True, "job_id": job_id}
    if mode == "saved" and site:
        return fail(request, "SAVED_TELEGRAM_ONLY", 400)
    # the default: hand the bytes straight to the browser, one transfer, no upload
    asyncio.create_task(start_watchdog(job_id, 30, "NO_START"))
    # A ticket good for this one job, so the key itself never lands in a URL,
    # a browser history or a log.
    return {"ok": True, "job_id": job_id,
            "download_url": f"/file/{job_id}?t={JOBS[job_id]['ticket']}"}


async def prepare_direct(job_id):
    """Find the CDN url early and keep it on the job, so the page can save the file
    straight from the source. Nothing about the session or a resolver's keys goes
    with it: only the media url the resolver published."""
    job = JOBS.get(job_id)
    if not job or not job.get("site"):
        return
    try:
        media_url, name = await asyncio.wait_for(
            asyncio.to_thread(resolve_social, job["site"], job["url"], job), timeout=75)
    except asyncio.TimeoutError:
        print("direct %s: resolve timed out" % job_id, flush=True)
        return
    except JobError as e:
        print("direct %s: %s" % (job_id, e.code), flush=True)
        return
    except Exception as e:
        print("direct %s: %s" % (job_id, type(e).__name__), flush=True)
        return
    if usable_media_url(media_url):
        # Ask the source for its first byte before this link is offered to a page.
        # A cdn that gates on Referer/Origin answers 403 to a browser, and a job
        # marked done on a link the page cannot take is worse than no link at all:
        # the page then saves nothing and the card reports the refusal's own body
        # size as the file. So the url is published only when the source really
        # serves it, and the byte count is only ever a real one.
        size = None
        serves = False
        try:
            probe = await asyncio.to_thread(
                lambda: requests.get(media_url, headers={"Range": "bytes=0-0",
                                                         "User-Agent": UA},
                                     timeout=15, stream=True))
            if probe.status_code in (200, 206):
                cr = probe.headers.get("content-range") or ""
                if "/" in cr:
                    size = int(cr.rsplit("/", 1)[1]) or None
                if size is None:
                    size = int(probe.headers.get("content-length") or 0) or None
                serves = True
            else:
                print("direct %s: source answered %s, keeping the proxy"
                      % (job_id, probe.status_code), flush=True)
            probe.close()
        except Exception as e:
            print("direct %s: probe %s, keeping the proxy"
                  % (job_id, type(e).__name__), flush=True)
        if serves and (size or 0) > 1024:
            job["direct_url"] = media_url
            job["direct_name"] = name
            # The job is not "queued" any more: the file has a home the page can
            # take it from. Leaving it queued let the NO_START watchdog fail a
            # job that was actually ready, which broke Instagram for a while.
            job.update(state="done", phase="done", pct=100, bytes=size, title=name)
            print("direct %s: %s (%s bytes)" % (job_id, media_url[:80], size), flush=True)
        else:
            # No usable source link: the page takes the file from /file as before,
            # and this job stays queued until it does.
            job.pop("direct_url", None)
            job.pop("direct_name", None)


@app.get("/jobs/{job_id}")
async def get_job(job_id: str, request: Request, authorization: str = Header(default=""),
                  client: str = Header(default="", alias="x-khazna-client")):
    auth(authorization, client)
    job = JOBS.get(job_id)
    if not job:
        return fail(request, "NO_JOB", 404)
    out = {k: job[k] for k in ("state", "phase", "pct", "bytes", "title", "error")}
    if job.get("direct_url"):
        out["direct_url"] = job["direct_url"]
        out["direct_name"] = job.get("direct_name")
    out["ok"] = True
    return out


@app.get("/saved")
async def saved(limit: int = 5, authorization: str = Header(default=""),
                client: str = Header(default="", alias="x-khazna-client")):
    """Read-only: what the account actually holds in Saved Messages, read through
    the same connection the jobs use. It proves a finished job landed."""
    auth(authorization, client)
    if not setup_done():
        return JSONResponse({"ok": False, "code": "NOT_SET_UP"}, status_code=409)
    try:
        c = await client_for_job()
        msgs = await c.get_messages("me", limit=max(1, min(int(limit), 20)))
    except Exception as e:
        return fail(request, "ERROR", 500, "saved: %s" % (str(e)[:200],))
    out = []
    for m in msgs:
        media = getattr(m, "document", None) or getattr(m, "video", None) or getattr(m, "photo", None)
        out.append({
            "id": m.id,
            "date": m.date.isoformat() if getattr(m, "date", None) else None,
            "title": (getattr(m, "message", "") or "").strip()[:120],
            "bytes": getattr(media, "size", None) if media is not None else None,
            "kind": type(media).__name__ if media is not None else "text",
        })
    return {"ok": True, "count": len(out), "messages": out}


class JobError(Exception):
    def __init__(self, code, detail=""):
        self.code = code
        self.detail = detail


def load_entities():
    raw = STORE.get("entities")
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except Exception:
        return {}


def save_entities(d):
    try:
        STORE.set(json.dumps(d), "entities")
    except Exception as e:
        print("could not save the entity cache: %s" % (str(e)[:120],), flush=True)


async def resolve_entity(client, chan, private):
    if private:
        return PeerChannel(int(chan))
    if str(chan).isdigit():
        for cand in (int(chan), PeerChannel(int(chan))):
            try:
                return await client.get_entity(cand)
            except Exception:
                pass
        raise JobError("ID_LINK")
    # A channel already seen goes straight from the cache: no username lookup,
    # so no flood wait and no cold-start penalty. Telegram's own answer is only
    # asked for once per channel.
    key = str(chan).lower()
    cached = load_entities().get(key)
    if cached and cached.get("id") and cached.get("hash"):
        try:
            return InputPeerChannel(int(cached["id"]), int(cached["hash"]))
        except Exception as e:
            print("cached peer for %r did not work: %s" % (chan, str(e)[:100]), flush=True)
    try:
        ent = await client.get_entity(chan)
    except FloodWaitError as e:
        print("resolve %r flood wait %ss" % (chan, getattr(e, 'seconds', '?')), flush=True)
        raise JobError("FLOOD")
    except Exception as e:
        low = (type(e).__name__ + ": " + str(e)).lower()
        print("resolve %r failed: %s" % (chan, low[:160]), flush=True)
        if "cannot find any entity" in low or "username" in low or "no user has" in low:
            raise JobError("NOT_FOUND")
        raise JobError("ERROR")
    try:
        d = load_entities()
        d[key] = {"id": ent.id, "hash": getattr(ent, "access_hash", 0) or 0,
                  "title": getattr(ent, "title", "") or ""}
        if len(d) > 60:
            d = dict(list(d.items())[-60:])
        save_entities(d)
    except Exception:
        pass
    return ent


async def open_media(client, chan, msg_id, private, job):
    entity = await resolve_entity(client, chan, private)
    msg = await client.get_messages(entity, ids=msg_id)
    if not msg:
        # a typo or a deleted message is not "this message has no video"
        raise JobError("NOT_FOUND", "no message %s in %r" % (msg_id, chan))
    if not msg.media:
        raise JobError("NO_MEDIA")
    doc = getattr(msg, "document", None) or getattr(msg, "video", None)
    photo = getattr(msg, "photo", None)
    if doc is None and photo is None:
        raise JobError("NO_MEDIA")
    if doc is None:
        # a photo is a perfectly good thing to save: take the largest size
        best = 0
        for s in (getattr(photo, "sizes", None) or []):
            n = getattr(s, "size", None)
            if n:
                best = max(best, n)
            else:
                for n2 in (getattr(s, "sizes", None) or []):
                    if isinstance(n2, int):
                        best = max(best, n2)
        size = best or None
        job["kind"] = "photo"
    else:
        size = getattr(doc, "size", None)
        mime = (getattr(doc, "mime_type", "") or "")
        job["kind"] = "photo" if mime.startswith("image/") else "video"
    job["bytes"] = size
    job["title"] = (getattr(msg, "message", "") or "").strip()[:80] or f"#{msg_id}"
    if size and size > MAX_BYTES:
        raise JobError("TOO_BIG")
    return msg, doc, size


def file_name(doc, job):
    for a in (getattr(doc, "attributes", None) or []):
        name = getattr(a, "file_name", None)
        if name:
            return name
    base = re.sub(r"[^\w\- \u0600-\u06FF]+", " ", job.get("title") or "khazna").strip()[:60] or "khazna"
    return base + (".jpg" if job.get("kind") == "photo" else ".mp4")


@app.get("/file/{job_id}")
async def download_file(job_id: str, request: Request, k: str = "", t: str = "",
                        authorization: str = Header(default=""),
                        client: str = Header(default="", alias="x-khazna-client")):
    """Stream the media from Telegram straight to the browser. One transfer:
    nothing is written to disk and nothing is uploaded to Saved Messages."""
    job = JOBS.get(job_id)
    ticket = (job or {}).get("ticket") or ""
    if not (t and ticket and hmac.compare_digest(str(t), ticket)):
        auth(authorization, client or k)
    if not job:
        return fail(request, "NO_JOB", 404)
    if job.get("proxied") or (job["state"] in ("streaming", "done")
                              and not job.get("direct_url")):
        return fail(request, "BUSY", 409)
    if job["state"] == "failed" and job.get("error") == "NO_START":
        return fail(request, "NO_START", 409)

    # A slot is held while bytes move. An aborted download used to keep its slot
    # for good and freeze every later press, so the wait has a ceiling and every
    # exit path hands the slot back, including a request cancelled mid-resolution.
    try:
        await asyncio.wait_for(JOB_SLOTS.acquire(), timeout=SLOT_WAIT)
    except asyncio.TimeoutError:
        return fail(request, "QUEUE_TIMEOUT", 503, "no slot within %ss" % SLOT_WAIT)
    held = {"on": True}

    def free_slot():
        if held["on"]:
            held["on"] = False
            JOB_SLOTS.release()

    job["proxied"] = True
    try:
        return await serve_job(job, request, free_slot)
    except BaseException:
        free_slot()
        raise


async def serve_job(job, request, free_slot):
    if job.get("site"):
        # a social link: resolve it to a real media URL, then stream that
        try:
            job.update(state="preparing", phase="prepare")
            media_url, name = await asyncio.wait_for(
                asyncio.to_thread(resolve_social, job["site"], job["url"], job), timeout=75)
            sess = job.get("_sess")
            def open_cdn():
                hdrs = {"Referer": job["url"], "Accept": "*/*", "Range": "bytes=0-"}
                if sess is not None:
                    return sess.get(media_url, headers=hdrs, stream=True, timeout=25)
                return http_get(media_url, stream=True, headers=hdrs)
            try:
                r = await asyncio.to_thread(open_cdn)
            except Exception as e:
                raise JobError("BLOCKED", "media fetch raised %s" % type(e).__name__)
            if r.status_code not in (200, 206):
                code = r.status_code
                r.close()
                if code in (401, 403):
                    raise JobError("BLOCKED", "media fetch answered %s" % code)
                raise JobError("ERROR", "media fetch answered %s" % code)
        except asyncio.TimeoutError:
            free_slot()
            job.update(state="failed", error="TIMEOUT")
            return fail(request, "TIMEOUT", 504)
        except JobError as e:
            free_slot()
            job.update(state="failed", error=e.code, message=(getattr(e, "detail", "") or None))
            return fail(request, e.code, 409)
        except Exception as e:
            free_slot()
            msg = (type(e).__name__ + ": " + str(e))[:200]
            print("site %s failed: %s" % (job.get("site"), msg), flush=True)
            job.update(state="failed", error="ERROR", message=msg)
            return fail(request, "ERROR", 500)

        size = int(r.headers.get("content-length") or 0) or None
        job["bytes"] = size
        job["title"] = name
        hdrs = {"Content-Disposition": 'attachment; filename="%s"' % name.replace('"', '')}
        if size:
            hdrs["Content-Length"] = str(size)
        ctype = r.headers.get("content-type") or "application/octet-stream"
        if ctype in ("application/octet-stream", "binary/octet-stream"):
            ctype = "video/mp4" if name.endswith(".mp4") else "image/jpeg"

        async def gen_http():
            sent = 0
            it = r.iter_content(256 * 1024)
            try:
                job.update(state="streaming", phase="stream")
                while True:
                    chunk = await asyncio.to_thread(next, it, None)
                    if not chunk:
                        break
                    sent += len(chunk)
                    job["sent"] = sent
                    if size:
                        job["pct"] = min(99, int(sent * 100 / size))
                    yield chunk
                job.update(state="done", phase="done", pct=100)
            except asyncio.CancelledError:
                job.update(state="failed", error="CANCELLED")
                raise
            except Exception as e:
                job.update(state="failed", error="ERROR", message=str(e)[:200])
            finally:
                try:
                    await asyncio.to_thread(r.close)
                except Exception:
                    pass
                free_slot()

        return StreamingResponse(gen_http(), media_type=ctype, headers=hdrs)
    try:
        job.update(state="preparing", phase="prepare")
        c = await client_for_job()
        # Telegram can hold a lookup for a long time when it is throttling us.
        # A slot must never be lost to a call that never returns.
        msg, doc, size = await asyncio.wait_for(
            open_media(c, job["chan"], job["msg_id"], job["private"], job), timeout=30)
    except asyncio.TimeoutError:
        free_slot()
        job.update(state="failed", error="TIMEOUT")
        return fail(request, "TIMEOUT", 504)
    except JobError as e:
        free_slot()
        job.update(state="failed", error=e.code, message=(getattr(e, "detail", "") or None))
        return fail(request, e.code, 409)
    except Exception as e:
        free_slot()
        msg = (type(e).__name__ + ": " + str(e))[:200]
        print("file %s failed before streaming: %s" % (job.get("id"), msg), flush=True)
        job.update(state="failed", error="ERROR", message=msg)
        return fail(request, "ERROR", 500)

    name = file_name(doc, job)
    headers = {"Content-Disposition": 'attachment; filename="%s"' % name.replace('"', '')}
    # Telegram's photo size hint is not always the exact byte count it sends,
    # and a Content-Length a few bytes short truncates the file. Photos go out
    # chunked instead; videos and documents keep the header.
    if size and job.get("kind") != "photo":
        headers["Content-Length"] = str(size)
    ctype = getattr(doc, "mime_type", None) or "application/octet-stream"
    if job.get("kind") == "photo":
        ctype = "image/jpeg"

    async def gen():
        sent = 0
        try:
            job.update(state="streaming", phase="stream")
            async for chunk in c.iter_download(msg.media, request_size=512 * 1024):
                sent += len(chunk)
                job["sent"] = sent
                if size:
                    job["pct"] = min(99, int(sent * 100 / size))
                yield chunk
            job["bytes"] = sent or job.get("bytes")
            job.update(state="done", phase="done", pct=100)
        except asyncio.CancelledError:
            job.update(state="failed", error="CANCELLED")
            raise
        except Exception as e:
            m = (type(e).__name__ + ": " + str(e))[:200]
            print("file %s broke mid-stream: %s" % (job.get("id"), m), flush=True)
            job.update(state="failed", error="ERROR", message=m)
        finally:
            free_slot()

    return StreamingResponse(gen(), media_type=ctype, headers=headers)


async def client_for_job():
    global CLIENT
    session = STORE.get()
    if not session:
        raise RuntimeError("NO_SESSION")
    if CLIENT is None or not CLIENT.is_connected():
        api_id = STORE.get("api_id")
        api_hash = STORE.get("api_hash")
        if not api_id or not api_hash:
            raise RuntimeError("NO_API_KEYS")
        CLIENT = TelegramClient(StringSession(session), int(api_id), api_hash)
        await CLIENT.connect()
    return CLIENT


async def start_watchdog(job_id, seconds, code):
    """A job that is accepted must start within a few seconds or say why not.
    Nothing is allowed to sit at queued forever."""
    await asyncio.sleep(seconds)
    job = JOBS.get(job_id)
    if job and job.get("state") in ("queued", "waiting") and not job.get("direct_url"):
        print("job %s never started in %ss -> %s" % (job_id, seconds, code), flush=True)
        job.update(state="failed", error=code)


async def run_job(job_id, chan, msg_id, private):
    job = JOBS[job_id]
    deadline = time.time() + JOB_TIMEOUT
    tmpdir = tempfile.mkdtemp(prefix="khazna-")
    path = None
    task = asyncio.current_task()

    # A job that hangs must not hold a slot forever: at the deadline it is
    # marked failed and cancelled, which releases the slot.
    async def watchdog():
        await asyncio.sleep(JOB_TIMEOUT)
        if job.get("state") in ("queued", "downloading"):
            print("job %s passed %ss, cancelling" % (job_id, JOB_TIMEOUT), flush=True)
            job.update(state="failed", error="TIMEOUT")
            if task is not None:
                task.cancel()

    wd = asyncio.create_task(watchdog())
    try:
        async with JOB_SLOTS:
            if job.get("state") == "failed":
                return          # it already told him it never started
            job["state"] = "downloading"
            job["phase"] = "download"
            client = await client_for_job()
            try:
                msg, doc, size = await open_media(client, chan, msg_id, private, job)
            except JobError as e:
                job.update(state="failed", error=e.code)
                return

            def down_cb(received, total):
                if total:
                    job["pct"] = min(99, int(received * 100 / total))
                    job["bytes"] = total

            path = await client.download_media(msg, file=tmpdir, progress_callback=down_cb)
            if not path:
                job.update(state="failed", error="DOWNLOAD_FAILED")
                return

            job.update(phase="upload", pct=0, state="downloading")

            def up_cb(sent, total):
                if total:
                    job["pct"] = min(99, int(sent * 100 / total))

            caption = (getattr(msg, "message", "") or "").strip()[:200]
            await client.send_file("me", path, caption=caption or None,
                                   progress_callback=up_cb)
            job.update(state="done", phase="done", pct=100)
    except asyncio.CancelledError:
        job.update(state="failed", error="TIMEOUT")
        return
    except asyncio.TimeoutError:
        job.update(state="failed", error="TIMEOUT")
    except Exception as e:
        import traceback
        msg = (type(e).__name__ + ": " + str(e))[:300]
        low = msg.lower()
        if "flood" in low or "wait of" in low:
            code = "FLOOD"
        elif "private" in low or "not a participant" in low or "chat admin" in low:
            code = "PRIVATE"
        elif "cannot find any entity" in low or "no user has" in low or "username" in low:
            code = "NOT_FOUND"
        elif "session" in low or "auth" in low:
            code = "AUTH"
        elif "too large" in low or "file is too big" in low:
            code = "TOO_BIG"
        else:
            code = "ERROR"
        print("job %s failed: %s" % (job_id, msg), flush=True)
        traceback.print_exc()
        job.update(state="failed", error=code, message=msg)
    finally:
        wd.cancel()
        try:
            if path and os.path.exists(path):
                os.remove(path)
            if os.path.isdir(tmpdir):
                os.rmdir(tmpdir)
        except Exception:
            pass


# ---------------------------------------------------------------- pages
PAGE = """<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{title}</title><style>
body{{margin:0;min-height:100vh;background:#0f1115;color:#f1f3f5;
font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;display:flex;
align-items:center;justify-content:center;padding:24px}}
main{{max-width:420px;width:100%}}
h1{{font-size:22px;margin:0 0 8px}}p{{color:#8b92a0;line-height:1.7;font-size:14px;margin:0 0 10px}}
a{{color:#ff6b35}}label{{display:block;margin:14px 0 6px;font-size:12px;color:#8b92a0}}
input{{width:100%;box-sizing:border-box;background:#171a20;border:1px solid rgba(255,255,255,.09);
border-radius:12px;padding:12px 14px;color:#f1f3f5;font-size:15px;font-family:inherit}}
input:focus{{outline:0;border-color:rgba(255,107,53,.6)}}
button{{width:100%;margin-top:18px;padding:13px;border:0;border-radius:12px;background:#ff6b35;
color:#1a0d06;font-weight:600;font-size:15px;font-family:inherit}}
button[disabled]{{opacity:.6}}.msg{{margin-top:14px;font-size:13px;color:#e0b25c;min-height:18px}}
.ok{{color:#3ecf8e}}.step[hidden]{{display:none}}
</style></head><body><main>{body}</main></body></html>"""

SETUP_HTML = PAGE.format(title="تسجيل خزنة", body="""
<h1>تسجيل خزنة مرة واحدة</h1>
<p>هات api_id و api_hash من my.telegram.org، وحط رقمك. الكود هيوصلك في تيليجرام.</p>

<form id="f1" class="step" autocomplete="on">
  <label for="username">api_id</label>
  <input id="username" name="username" type="text" inputmode="numeric"
         autocomplete="username" spellcheck="false" autocapitalize="off">
  <label for="password">api_hash</label>
  <input id="password" name="password" type="password" autocomplete="current-password">
  <label for="phone">رقم التليفون (يبدأ بـ +)</label>
  <input id="phone" name="phone" type="tel" autocomplete="tel" dir="ltr" placeholder="+201234567890">
  <button type="submit">ابعث الكود</button>
  <div class="msg" id="m1"></div>
</form>

<form id="f2" class="step" hidden>
  <label for="code">الكود اللي وصلك في تيليجرام</label>
  <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" dir="ltr">
  <button type="submit">تأكيد</button>
  <div class="msg" id="m2"></div>
</form>

<form id="f3" class="step" hidden>
  <label for="pwd">باسورد التحقق بخطوتين (لو مفعّل)</label>
  <input id="pwd" name="password" type="password" autocomplete="current-password">
  <button type="submit">تأكيد</button>
  <div class="msg" id="m3"></div>
</form>

<div id="done" class="step" hidden>
  <h1 class="ok">تم</h1>
  <p>الحساب اتوصل والجلسة اتحفظت. الصفحة دي بتتقفل خلاص، تقدر تقفلها.</p>
</div>

<script>
let token = "";
const show = id => ["f1","f2","f3","done"].forEach(x => {
  const el = document.getElementById(x); if (el) el.hidden = (x !== id);
});
const K = new URLSearchParams(location.search).get("k") || "";
const post = async (path, body) => {
  const r = await fetch(path + (K ? "?k=" + encodeURIComponent(K) : ""),
                        {method:"POST", headers:{"content-type":"application/json"},
                         body: JSON.stringify(body)});
  return {status: r.status, data: await r.json().catch(() => ({}))};
};
document.getElementById("f1").addEventListener("submit", async e => {
  e.preventDefault();
  const m = document.getElementById("m1"); m.textContent = "بعت الكود…"; m.className = "msg";
  const {status, data} = await post("/setup/start", {
    api_id: document.getElementById("username").value.trim(),
    api_hash: document.getElementById("password").value.trim(),
    phone: document.getElementById("phone").value.trim(),
  });
  if (data.ok) { token = data.token; show("f2"); m.textContent = ""; }
  else { m.textContent = data.message || data.error || ("فشل " + status); }
});
document.getElementById("f2").addEventListener("submit", async e => {
  e.preventDefault();
  const m = document.getElementById("m2"); m.textContent = "بنتأكد…"; m.className = "msg";
  const {status, data} = await post("/setup/code", {token,
    code: document.getElementById("code").value.trim()});
  if (data.ok && data.step === "password") { show("f3"); m.textContent = ""; }
  else if (data.ok) { show("done"); }
  else { m.textContent = data.message || data.error || ("فشل " + status); }
});
document.getElementById("f3").addEventListener("submit", async e => {
  e.preventDefault();
  const m = document.getElementById("m3"); m.textContent = "بنتأكد…"; m.className = "msg";
  const {status, data} = await post("/setup/password", {token,
    password: document.getElementById("pwd").value});
  if (data.ok) { show("done"); }
  else { m.textContent = data.message || data.error || ("فشل " + status); }
});
</script>
""")


# ---------------------------------------------------------------- last word
# A route that does not exist answers with a code as well: Starlette's English
# {"detail": "Not Found"} is not something a caller should ever see.
from starlette.exceptions import HTTPException as _StarletteHTTPException


@app.exception_handler(_StarletteHTTPException)
async def unmatched_route(request: Request, exc: _StarletteHTTPException):
    code = "BAD_TOKEN" if exc.status_code in (401, 403) else "ERROR"
    return fail(request, code, exc.status_code, "http %s %s" % (exc.status_code, exc.detail))
