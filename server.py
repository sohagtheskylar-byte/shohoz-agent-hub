Here is the complete source code for the Shohoz Agent Support Portal.

---

## 📁 Backend

### `/app/backend/.env`
```env
MONGO_URL="mongodb://localhost:27017"
DB_NAME="shohoz_kb"
CORS_ORIGINS="*"
JWT_SECRET="2f9b1c4d6e8a0f3b5c7d9e1a3b5c7d9e1a3b5c7d9e1a3b5c7d9e1a3b5c7d9e1a"
ADMIN_EMAIL="admin@shohoz.com"
ADMIN_PASSWORD="ShohozAdmin@2026"
SEED_AGENT_EMAIL="agent@shohoz.com"
SEED_AGENT_PASSWORD="ShohozAgent@2026"
```

### `/app/backend/server.py`
```python
from dotenv import load_dotenv
from pathlib import Path

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

import os
import uuid
import logging
import bcrypt
import jwt
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, APIRouter, HTTPException, Depends, Request, Query
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field, EmailStr

mongo_url = os.environ["MONGO_URL"]
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ["DB_NAME"]]

JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_DAYS = 7

app = FastAPI(title="Shohoz Agent Support Portal API")
api = APIRouter(prefix="/api")

# ─── Models ───
class UserPublic(BaseModel):
    id: str; email: EmailStr; name: str; role: str; team: str

class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6)
    name: str = Field(min_length=1)
    team: str = "All"

class LoginIn(BaseModel):
    email: EmailStr; password: str

class CategoryIn(BaseModel):
    name: str; slug: str; icon: str = "Folder"; description: str = ""; order: int = 0

class CategoryOut(CategoryIn):
    id: str

class ReplyTexts(BaseModel):
    bangla: str = ""; english: str = ""; banglish: str = ""

class TopicIn(BaseModel):
    category_id: str
    title: str
    description: str = ""
    steps: List[str] = []
    example_replies: ReplyTexts = ReplyTexts()
    important_notes: List[str] = []
    tags: List[str] = []
    team: str = "All"

class TopicOut(TopicIn):
    id: str; created_at: str; updated_at: str

class NoticeIn(BaseModel):
    message: str; level: str = "general"; detail: str = ""

class NoticeOut(NoticeIn):
    id: str; created_at: str

# ─── Auth utils ───
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))

def create_access_token(user: Dict[str, Any]) -> str:
    payload = {
        "sub": user["id"], "email": user["email"], "role": user["role"],
        "exp": datetime.now(timezone.utc) + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS),
    }
    return jwt.encode(payload, os.environ["JWT_SECRET"], algorithm=JWT_ALGORITHM)

async def get_current_user(request: Request) -> Dict[str, Any]:
    token = None
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]
    if not token:
        token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(token, os.environ["JWT_SECRET"], algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = await db.users.find_one({"id": payload["sub"]}, {"_id": 0, "password_hash": 0})
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

async def require_admin(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return user

def user_public(u: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": u["id"], "email": u["email"], "name": u["name"], "role": u["role"], "team": u.get("team", "All")}

# ─── Auth endpoints ───
@api.post("/auth/register")
async def register(body: RegisterIn):
    email = body.email.lower()
    if await db.users.find_one({"email": email}):
        raise HTTPException(status_code=400, detail="Email already registered")
    user_doc = {
        "id": str(uuid.uuid4()), "email": email,
        "password_hash": hash_password(body.password),
        "name": body.name, "role": "agent", "team": body.team,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    await db.users.insert_one(user_doc)
    pub = user_public(user_doc)
    return {"user": pub, "token": create_access_token(pub)}

@api.post("/auth/login")
async def login(body: LoginIn):
    email = body.email.lower()
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    pub = user_public(user)
    return {"user": pub, "token": create_access_token(pub)}

@api.get("/auth/me")
async def me(user=Depends(get_current_user)):
    return user_public(user)

# ─── Categories ───
@api.get("/categories", response_model=List[CategoryOut])
async def list_categories():
    return await db.categories.find({}, {"_id": 0}).sort("order", 1).to_list(500)

@api.post("/categories", response_model=CategoryOut)
async def create_category(body: CategoryIn, _=Depends(require_admin)):
    doc = body.model_dump(); doc["id"] = str(uuid.uuid4())
    await db.categories.insert_one(doc); doc.pop("_id", None)
    return doc

@api.put("/categories/{cat_id}", response_model=CategoryOut)
async def update_category(cat_id: str, body: CategoryIn, _=Depends(require_admin)):
    res = await db.categories.update_one({"id": cat_id}, {"$set": body.model_dump()})
    if res.matched_count == 0: raise HTTPException(404, "Category not found")
    return await db.categories.find_one({"id": cat_id}, {"_id": 0})

@api.delete("/categories/{cat_id}")
async def delete_category(cat_id: str, _=Depends(require_admin)):
    res = await db.categories.delete_one({"id": cat_id})
    if res.deleted_count == 0: raise HTTPException(404, "Category not found")
    return {"ok": True}

# ─── Topics ───
def _topic_doc(body: TopicIn) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "id": str(uuid.uuid4()),
        "category_id": body.category_id, "title": body.title,
        "description": body.description, "steps": body.steps,
        "example_replies": body.example_replies.model_dump(),
        "important_notes": body.important_notes, "tags": body.tags,
        "team": body.team, "created_at": now, "updated_at": now,
    }

@api.get("/topics", response_model=List[TopicOut])
async def list_topics(category_id: Optional[str] = None, q: Optional[str] = None):
    query: Dict[str, Any] = {}
    if category_id: query["category_id"] = category_id
    if q:
        regex = {"$regex": q, "$options": "i"}
        query["$or"] = [{"title": regex}, {"description": regex}, {"tags": regex}]
    return await db.topics.find(query, {"_id": 0}).sort("title", 1).to_list(1000)

@api.get("/topics/{topic_id}", response_model=TopicOut)
async def get_topic(topic_id: str):
    doc = await db.topics.find_one({"id": topic_id}, {"_id": 0})
    if not doc: raise HTTPException(404, "Topic not found")
    return doc

@api.post("/topics", response_model=TopicOut)
async def create_topic(body: TopicIn, _=Depends(require_admin)):
    doc = _topic_doc(body); await db.topics.insert_one(doc); doc.pop("_id", None)
    return doc

@api.put("/topics/{topic_id}", response_model=TopicOut)
async def update_topic(topic_id: str, body: TopicIn, _=Depends(require_admin)):
    update = {
        "category_id": body.category_id, "title": body.title,
        "description": body.description, "steps": body.steps,
        "example_replies": body.example_replies.model_dump(),
        "important_notes": body.important_notes, "tags": body.tags,
        "team": body.team, "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    res = await db.topics.update_one({"id": topic_id}, {"$set": update})
    if res.matched_count == 0: raise HTTPException(404, "Topic not found")
    return await db.topics.find_one({"id": topic_id}, {"_id": 0})

@api.delete("/topics/{topic_id}")
async def delete_topic(topic_id: str, _=Depends(require_admin)):
    res = await db.topics.delete_one({"id": topic_id})
    if res.deleted_count == 0: raise HTTPException(404, "Topic not found")
    return {"ok": True}

@api.get("/search")
async def search(q: str = Query(..., min_length=1)):
    regex = {"$regex": q, "$options": "i"}
    topics = await db.topics.find(
        {"$or": [{"title": regex}, {"description": regex}, {"tags": regex}]},
        {"_id": 0},
    ).limit(20).to_list(20)
    return {"topics": topics}

# ─── Notices ───
@api.get("/notices", response_model=List[NoticeOut])
async def list_notices():
    return await db.notices.find({}, {"_id": 0}).sort("created_at", -1).to_list(200)

@api.post("/notices", response_model=NoticeOut)
async def create_notice(body: NoticeIn, _=Depends(require_admin)):
    doc = body.model_dump()
    doc["id"] = str(uuid.uuid4())
    doc["created_at"] = datetime.now(timezone.utc).isoformat()
    await db.notices.insert_one(doc); doc.pop("_id", None)
    return doc

@api.put("/notices/{nid}", response_model=NoticeOut)
async def update_notice(nid: str, body: NoticeIn, _=Depends(require_admin)):
    res = await db.notices.update_one({"id": nid}, {"$set": body.model_dump()})
    if res.matched_count == 0: raise HTTPException(404, "Notice not found")
    return await db.notices.find_one({"id": nid}, {"_id": 0})

@api.delete("/notices/{nid}")
async def delete_notice(nid: str, _=Depends(require_admin)):
    res = await db.notices.delete_one({"id": nid})
    if res.deleted_count == 0: raise HTTPException(404, "Notice not found")
    return {"ok": True}

# ─── Favorites ───
@api.get("/favorites")
async def list_favorites(user=Depends(get_current_user)):
    items = await db.favorites.find({"user_id": user["id"]}, {"_id": 0}).to_list(500)
    topic_ids = [f["topic_id"] for f in items]
    topics = await db.topics.find({"id": {"$in": topic_ids}}, {"_id": 0}).to_list(500)
    return {"favorites": items, "topics": topics}

@api.post("/favorites/{topic_id}")
async def add_favorite(topic_id: str, user=Depends(get_current_user)):
    existing = await db.favorites.find_one({"user_id": user["id"], "topic_id": topic_id})
    if existing: return {"ok": True}
    await db.favorites.insert_one({
        "id": str(uuid.uuid4()), "user_id": user["id"], "topic_id": topic_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
    })
    return {"ok": True}

@api.delete("/favorites/{topic_id}")
async def remove_favorite(topic_id: str, user=Depends(get_current_user)):
    await db.favorites.delete_one({"user_id": user["id"], "topic_id": topic_id})
    return {"ok": True}

@api.get("/")
async def root():
    return {"ok": True, "service": "Shohoz Agent Support Portal"}

app.include_router(api)
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CORS_ORIGINS", "*").split(","),
    allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

# ─── Seed ───
SEED_CATEGORIES = [
    {"name": "Bus Inbound", "slug": "bus-inbound", "icon": "Bus", "description": "Bus booking, schedule, and counter support.", "order": 1},
    {"name": "Digital Services", "slug": "digital-services", "icon": "Smartphone", "description": "App, payment & digital wallet issues.", "order": 2},
    {"name": "BR NOC", "slug": "br-noc", "icon": "ShieldCheck", "description": "Bangladesh Railway Network Operations Center workflows.", "order": 3},
    {"name": "BR Email Support", "slug": "br-email", "icon": "Mail", "description": "Email handling guidelines for Bangladesh Railway.", "order": 4},
    {"name": "BR Inbound", "slug": "br-inbound", "icon": "Train", "description": "Inbound call handling for Bangladesh Railway.", "order": 5},
    {"name": "BPO", "slug": "bpo", "icon": "Headphones", "description": "BPO partner workflows and escalations.", "order": 6},
    {"name": "Customer Service Guideline", "slug": "cs-guideline", "icon": "BookOpen", "description": "Tone, language and de-escalation playbooks.", "order": 7},
]

async def seed_data():
    await db.users.create_index("email", unique=True)
    await db.categories.create_index("slug", unique=True)
    await db.topics.create_index("title")
    await db.favorites.create_index([("user_id", 1), ("topic_id", 1)], unique=True)

    admin_email = os.environ["ADMIN_EMAIL"].lower()
    admin = await db.users.find_one({"email": admin_email})
    if not admin:
        await db.users.insert_one({
            "id": str(uuid.uuid4()), "email": admin_email,
            "password_hash": hash_password(os.environ["ADMIN_PASSWORD"]),
            "name": "Shohoz Admin", "role": "admin", "team": "All",
            "created_at": datetime.now(timezone.utc).isoformat(),
        })
    elif not verify_password(os.environ["ADMIN_PASSWORD"], admin["password_hash"]):
        await db.users.update_one({"email": admin_email},
            {"$set": {"password_hash": hash_password(os.environ["ADMIN_PASSWORD"])}})

    agent_email = os.environ["SEED_AGENT_EMAIL"].lower()
    if not await db.users.find_one({"email": agent_email}):
        await db.users.insert_one({
            "id": str(uuid.uuid4()), "email": agent_email,
            "password_hash": hash_password(os.environ["SEED_AGENT_PASSWORD"]),
            "name": "Demo Agent", "role": "agent", "team": "Digital Services",
            "created_at": datetime.now(timezone.utc).isoformat(),
        })

    for c in SEED_CATEGORIES:
        if not await db.categories.find_one({"slug": c["slug"]}):
            await db.categories.insert_one({**c, "id": str(uuid.uuid4())})

    if await db.topics.count_documents({}) == 0:
        cats = {c["slug"]: c async for c in db.categories.find({}, {"_id": 0})}
        sample_topics = [
            {"category_id": cats["bus-inbound"]["id"], "title": "Bus Ticket Refund — Cancellation Policy",
             "description": "Steps to process a refund when a customer cancels a bus ticket.",
             "steps": ["Verify PNR and mobile.", "Check cancellation window (>6h = full refund).",
                       "Initiate refund via dashboard.", "Share 3–5 working day timeline."],
             "example_replies": {"bangla": "আপনার টিকিটটি সফলভাবে বাতিল করা হয়েছে।",
                                 "english": "Your ticket has been cancelled successfully. Refund in 3-5 working days.",
                                 "banglish": ""},
             "important_notes": ["No refund within 2 hours of departure.",
                                 "Counter tickets refund from issuing counter."],
             "tags": ["refund", "bus", "cancellation"], "team": "All"},
            {"category_id": cats["digital-services"]["id"], "title": "App Login OTP Not Received",
             "description": "Troubleshooting flow when OTP is not received.",
             "steps": ["Confirm registered mobile.", "Check network/signal.",
                       "Try call-OTP after 60s.", "Escalate to Tech with screenshot."],
             "example_replies": {"bangla": "আপনার নম্বরটি কনফার্ম করুন, আমরা আবার OTP পাঠাচ্ছি।",
                                 "english": "Please confirm your registered mobile. We will resend the OTP.",
                                 "banglish": "Apnar registered number ta confirm korun, amra abar OTP pathiye dichchi."},
             "important_notes": ["Never share or ask the OTP from the customer."],
             "tags": ["urgent", "otp", "app"], "team": "Digital Services"},
            {"category_id": cats["cs-guideline"]["id"], "title": "De-escalation — Angry Customer Script",
             "description": "Tone, empathy and language for angry customers.",
             "steps": ["Acknowledge feelings.", "Apologize sincerely.",
                       "Offer clear next step.", "Confirm resolution timeline."],
             "example_replies": {"bangla": "আপনার অসুবিধার জন্য আন্তরিকভাবে দুঃখিত।",
                                 "english": "I'm really sorry for the inconvenience. Let me look into it right away.",
                                 "banglish": ""},
             "important_notes": ["Never argue. Never interrupt. Never overpromise."],
             "tags": ["complaint", "guideline"], "team": "All"},
            {"category_id": cats["br-inbound"]["id"], "title": "Train PNR Status Check",
             "description": "How to check BR PNR status.",
             "steps": ["Ask 10-digit PNR.", "Check BR Inbound dashboard.",
                       "Explain confirmed/RAC/waiting.", "Suggest alternatives if waiting."],
             "example_replies": {"bangla": "আপনার PNR অনুযায়ী টিকিটটি কনফার্ম। আসন: A1-23।",
                                 "english": "As per your PNR, your seat is confirmed. Coach A1, Seat 23.",
                                 "banglish": ""},
             "important_notes": ["Always cross-check coach number before sharing."],
             "tags": ["train", "pnr"], "team": "All"},
        ]
        for t in sample_topics:
            await db.topics.insert_one(_topic_doc(TopicIn(**t)))

    if await db.notices.count_documents({}) == 0:
        for n in [
            {"message": "Eid Special: All bus refunds processed within 24h till March 31.", "level": "important",
             "detail": "Feb 20 – Mar 31 refund SLA reduced from 3-5 days to 24h. Use priority queue."},
            {"message": "URGENT: Payment gateway maintenance tonight 11:30 PM – 1:00 AM.", "level": "urgent",
             "detail": "bKash & Nagad transactions may fail. Apologize, suggest retry after 1 AM."},
            {"message": "New de-escalation training video uploaded in BPO portal.", "level": "general",
             "detail": "Watch the 12-minute video before March 5. Mandatory for all BPO agents."},
        ]:
            await db.notices.insert_one({**n, "id": str(uuid.uuid4()),
                                         "created_at": datetime.now(timezone.utc).isoformat()})
    logger.info("Seed completed.")

@app.on_event("startup")
async def on_startup():
    try: await seed_data()
    except Exception as e: logger.exception("Seed failed: %s", e)

@app.on_event("shutdown")
async def on_shutdown():
    client.close()
```

---

## 📁 Frontend

### `/app/frontend/src/App.js`
```jsx
import { BrowserRouter, Routes, Route } from "react-router-dom";
import { AuthProvider } from "@/context/AuthContext";
import { ThemeProvider } from "@/context/ThemeContext";
import Layout from "@/components/Layout";
import Home from "@/pages/Home";
import Login from "@/pages/Login";
import Register from "@/pages/Register";
import CategoryPage from "@/pages/CategoryPage";
import TopicPage from "@/pages/TopicPage";
import FavoritesPage from "@/pages/Favorites";
import NoticesPage from "@/pages/NoticesPage";
import Admin from "@/pages/Admin";
import SearchPage from "@/pages/SearchPage";

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <Layout>
            <Routes>
              <Route path="/" element={<Home />} />
              <Route path="/login" element={<Login />} />
              <Route path="/register" element={<Register />} />
              <Route path="/categories/:slug" element={<CategoryPage />} />
              <Route path="/topics/:id" element={<TopicPage />} />
              <Route path="/favorites" element={<FavoritesPage />} />
              <Route path="/notices" element={<NoticesPage />} />
              <Route path="/admin" element={<Admin />} />
              <Route path="/search" element={<SearchPage />} />
            </Routes>
          </Layout>
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}
```

### `/app/frontend/src/lib/api.js`
```jsx
import axios from "axios";

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL;
export const API = `${BACKEND_URL}/api`;

const TOKEN_KEY = "shohoz_token";
export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const setToken = (t) => {
  if (t) localStorage.setItem(TOKEN_KEY, t);
  else localStorage.removeItem(TOKEN_KEY);
};

export const api = axios.create({ baseURL: API });
api.interceptors.request.use((config) => {
  const t = getToken();
  if (t) config.headers.Authorization = `Bearer ${t}`;
  return config;
});

export function fmtError(detail) {
  if (detail == null) return "Something went wrong.";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail))
    return detail.map((e) => (e && typeof e.msg === "string" ? e.msg : JSON.stringify(e))).join(" ");
  if (detail && typeof detail.msg === "string") return detail.msg;
  return String(detail);
}
```

### `/app/frontend/src/context/AuthContext.jsx`
```jsx
import { createContext, useContext, useEffect, useState, useCallback } from "react";
import { api, setToken, getToken, fmtError } from "@/lib/api";

const AuthContext = createContext(null);
export const useAuth = () => useContext(AuthContext);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    const t = getToken();
    if (!t) { setUser(false); setLoading(false); return; }
    try {
      const { data } = await api.get("/auth/me");
      setUser(data);
    } catch {
      setToken(null); setUser(false);
    } finally { setLoading(false); }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  const login = async (email, password) => {
    try {
      const { data } = await api.post("/auth/login", { email, password });
      setToken(data.token); setUser(data.user);
      return { ok: true };
    } catch (e) {
      return { ok: false, error: fmtError(e.response?.data?.detail) || e.message };
    }
  };

  const register = async (form) => {
    try {
      const { data } = await api.post("/auth/register", form);
      setToken(data.token); setUser(data.user);
      return { ok: true };
    } catch (e) {
      return { ok: false, error: fmtError(e.response?.data?.detail) || e.message };
    }
  };

  const logout = () => { setToken(null); setUser(false); };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, refresh }}>
      {children}
    </AuthContext.Provider>
  );
}
```

### `/app/frontend/src/context/ThemeContext.jsx`
```jsx
import { createContext, useContext, useEffect, useState } from "react";

const ThemeContext = createContext(null);
export const useTheme = () => useContext(ThemeContext);

export function ThemeProvider({ children }) {
  const [theme, setTheme] = useState(() => {
    const stored = localStorage.getItem("shohoz_theme");
    if (stored) return stored;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") root.classList.add("dark");
    else root.classList.remove("dark");
    localStorage.setItem("shohoz_theme", theme);
  }, [theme]);

  const toggle = () => setTheme((t) => (t === "dark" ? "light" : "dark"));
  return <ThemeContext.Provider value={{ theme, toggle }}>{children}</ThemeContext.Provider>;
}
```

### `/app/frontend/src/components/Logo.jsx`
```jsx
import { motion } from "framer-motion";

export const ShohozLogo = ({ size = 40, withText = true, animated = false }) => {
  const Wrap = animated ? motion.div : "div";
  const props = animated
    ? { initial: { scale: 0.6, opacity: 0 }, animate: { scale: 1, opacity: 1 },
        transition: { type: "spring", stiffness: 220, damping: 14, delay: 0.1 } }
    : {};
  return (
    <Wrap {...props} className="flex items-center gap-2.5" data-testid="shohoz-logo">
      <div className="flex items-center justify-center rounded-xl text-white font-display font-extrabold shadow-md shadow-emerald-500/20"
        style={{ width: size, height: size,
          backgroundImage: "linear-gradient(135deg, #34c759 0%, #28a745 60%, #1a7a31 100%)",
          fontSize: size * 0.5 }}>
        S
      </div>
      {withText && (
        <span className="font-display font-bold text-xl tracking-tight" data-testid="shohoz-wordmark">
          shohoz<span className="text-shohoz">.</span>
        </span>
      )}
    </Wrap>
  );
};
```

### `/app/frontend/src/components/NoticeTicker.jsx`
```jsx
import { useEffect, useState } from "react";
import Marquee from "react-fast-marquee";
import { Megaphone, AlertTriangle } from "lucide-react";
import { api } from "@/lib/api";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { Link } from "react-router-dom";

const levelStyles = {
  urgent: "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-200",
  important: "bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200",
  general: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200",
};

export default function NoticeTicker() {
  const [notices, setNotices] = useState([]);
  const [open, setOpen] = useState(null);

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try { const { data } = await api.get("/notices"); if (mounted) setNotices(data); } catch {}
    };
    load();
    const i = setInterval(load, 60000);
    return () => { mounted = false; clearInterval(i); };
  }, []);

  if (!notices.length) return null;
  const hasUrgent = notices.some((n) => n.level === "urgent");

  return (
    <>
      <div className="w-full text-white sticky top-0 z-50 shadow-sm"
        style={{ background: "linear-gradient(90deg,#218838 0%,#28a745 50%,#34c759 100%)" }}
        data-testid="notice-ticker">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex items-center gap-3 py-2 text-sm">
          <div className="flex items-center gap-2 shrink-0 font-semibold">
            {hasUrgent ? <AlertTriangle size={16} className="animate-pulse" /> : <Megaphone size={16} />}
            <span className="hidden sm:inline">Notice</span>
          </div>
          <div className="flex-1 overflow-hidden">
            <Marquee gradient={false} speed={45} pauseOnHover>
              {notices.map((n) => (
                <button key={n.id} onClick={() => setOpen(n)}
                  className="mx-6 hover:underline focus:underline"
                  data-testid={`notice-item-${n.id}`}>
                  <span className={`inline-block text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md mr-2 ${levelStyles[n.level] || levelStyles.general}`}>
                    {n.level}
                  </span>
                  <span className={n.level === "urgent" ? "font-bold" : ""}>{n.message}</span>
                </button>
              ))}
            </Marquee>
          </div>
          <Link to="/notices"
            className="shrink-0 text-xs font-medium border border-white/30 hover:bg-white/10 rounded-full px-3 py-1 transition-colors"
            data-testid="view-all-notices-link">
            View all
          </Link>
        </div>
      </div>

      <Dialog open={!!open} onOpenChange={(v) => !v && setOpen(null)}>
        <DialogContent data-testid="notice-detail-dialog">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md ${levelStyles[open?.level] || levelStyles.general}`}>
                {open?.level}
              </span>
              <span>{open?.message}</span>
            </DialogTitle>
            <DialogDescription className="pt-3 text-base whitespace-pre-line">
              {open?.detail || "No additional details."}
            </DialogDescription>
          </DialogHeader>
          <div className="text-xs text-muted-foreground">
            Posted: {open?.created_at?.slice(0, 19).replace("T", " ")}
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
```

### `/app/frontend/src/components/Header.jsx`
```jsx
import { Link, useNavigate } from "react-router-dom";
import { Moon, Sun, LogOut, Settings, Star, Bell, User } from "lucide-react";
import { ShohozLogo } from "@/components/Logo";
import { useTheme } from "@/context/ThemeContext";
import { useAuth } from "@/context/AuthContext";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

export default function Header() {
  const { theme, toggle } = useTheme();
  const { user, logout } = useAuth();
  const nav = useNavigate();

  return (
    <header className="sticky top-[36px] z-40 backdrop-blur-xl bg-background/80 border-b border-border" data-testid="app-header">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
        <Link to="/" className="flex items-center" data-testid="header-home-link">
          <ShohozLogo size={36} />
        </Link>

        <nav className="hidden md:flex items-center gap-1 text-sm font-medium">
          <Link to="/" className="px-3 py-2 rounded-lg hover:bg-secondary" data-testid="nav-home-link">Home</Link>
          <Link to="/notices" className="px-3 py-2 rounded-lg hover:bg-secondary" data-testid="nav-notices-link">Notices</Link>
          {user && <Link to="/favorites" className="px-3 py-2 rounded-lg hover:bg-secondary" data-testid="nav-favorites-link">Favorites</Link>}
          {user?.role === "admin" && <Link to="/admin" className="px-3 py-2 rounded-lg hover:bg-secondary" data-testid="nav-admin-link">Admin</Link>}
        </nav>

        <div className="flex items-center gap-2">
          <Button variant="ghost" size="icon" onClick={toggle} aria-label="toggle theme"
            data-testid="theme-toggle-btn" id="dark-mode-toggle">
            {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
          </Button>

          {user ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" className="rounded-full pl-2 pr-3 gap-2 border-border" data-testid="user-menu-trigger">
                  <div className="w-7 h-7 rounded-full bg-shohoz text-white flex items-center justify-center text-xs font-bold">
                    {user.name?.[0]?.toUpperCase() || "A"}
                  </div>
                  <span className="hidden sm:inline text-sm">{user.name}</span>
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuLabel>
                  <div className="flex flex-col">
                    <span className="text-sm font-medium">{user.name}</span>
                    <span className="text-xs text-muted-foreground">{user.email}</span>
                    <span className="text-[10px] uppercase tracking-wider mt-1 text-shohoz font-bold">
                      {user.role} · {user.team}
                    </span>
                  </div>
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => nav("/favorites")}><Star size={14} className="mr-2" /> Favorites</DropdownMenuItem>
                <DropdownMenuItem onClick={() => nav("/notices")}><Bell size={14} className="mr-2" /> Notices</DropdownMenuItem>
                {user.role === "admin" && (
                  <DropdownMenuItem onClick={() => nav("/admin")}><Settings size={14} className="mr-2" /> Admin Panel</DropdownMenuItem>
                )}
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => { logout(); nav("/"); }}>
                  <LogOut size={14} className="mr-2" /> Logout
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          ) : (
            <Button onClick={() => nav("/login")} className="bg-shohoz hover:bg-shohoz-hover text-white" data-testid="header-login-btn">
              <User size={16} className="mr-1.5" /> Sign in
            </Button>
          )}
        </div>
      </div>
    </header>
  );
}
```

### `/app/frontend/src/components/Layout.jsx`
```jsx
import NoticeTicker from "@/components/NoticeTicker";
import Header from "@/components/Header";
import { Toaster } from "@/components/ui/sonner";

export default function Layout({ children }) {
  return (
    <div className="min-h-screen flex flex-col">
      <NoticeTicker />
      <Header />
      <main className="flex-1">{children}</main>
      <footer className="border-t border-border py-6 text-center text-xs text-muted-foreground">
        © {new Date().getFullYear()} Shohoz Agent Support Portal · Internal use only
      </footer>
      <Toaster richColors position="top-right" />
    </div>
  );
}
```

### `/app/frontend/src/components/SearchBar.jsx`
```jsx
import { useEffect, useState, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { Search, Loader2 } from "lucide-react";
import { api } from "@/lib/api";

export default function SearchBar({ size = "lg" }) {
  const [q, setQ] = useState("");
  const [results, setResults] = useState([]);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const nav = useNavigate();
  const ref = useRef(null);

  useEffect(() => {
    if (q.trim().length < 2) { setResults([]); return; }
    setLoading(true);
    const t = setTimeout(async () => {
      try {
        const { data } = await api.get(`/search?q=${encodeURIComponent(q)}`);
        setResults(data.topics || []); setOpen(true);
      } finally { setLoading(false); }
    }, 250);
    return () => clearTimeout(t);
  }, [q]);

  useEffect(() => {
    const handler = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  return (
    <div ref={ref} className={`relative w-full ${size === "lg" ? "max-w-2xl" : "max-w-md"} mx-auto`}>
      <div className="relative">
        <Search size={size === "lg" ? 20 : 16}
          className="absolute left-4 top-1/2 -translate-y-1/2 text-muted-foreground" />
        <input value={q} onChange={(e) => setQ(e.target.value)}
          onFocus={() => q && setOpen(true)}
          placeholder="Search PNR issue, refund policy, OTP problem…"
          className={`w-full pl-12 pr-4 ${size === "lg" ? "py-4 text-lg rounded-2xl" : "py-2.5 rounded-xl"} bg-card border border-border shadow-sm focus:outline-none focus:ring-4 focus:ring-shohoz/15 focus:border-shohoz transition-all`}
          data-testid="global-search-input" id="search-input" />
        {loading && <Loader2 size={18} className="absolute right-4 top-1/2 -translate-y-1/2 text-muted-foreground animate-spin" />}
      </div>

      {open && q.length >= 2 && (
        <div className="absolute z-30 mt-2 w-full bg-card border border-border rounded-2xl shadow-xl overflow-hidden">
          {results.length === 0 ? (
            <div className="p-6 text-center text-sm text-muted-foreground">No matches found.</div>
          ) : (
            <ul className="max-h-96 overflow-auto divide-y divide-border">
              {results.map((t) => (
                <li key={t.id}>
                  <button onClick={() => { setOpen(false); setQ(""); nav(`/topics/${t.id}`); }}
                    className="w-full text-left px-4 py-3 hover:bg-secondary transition-colors"
                    data-testid={`search-result-${t.id}`}>
                    <div className="font-medium">{t.title}</div>
                    <div className="text-xs text-muted-foreground line-clamp-1">{t.description}</div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
```

### `/app/frontend/src/components/ReadyReplyTabs.jsx`
```jsx
import { useState } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Copy, Check } from "lucide-react";
import { toast } from "sonner";

export default function ReadyReplyTabs({ replies, team }) {
  const [copied, setCopied] = useState(null);
  const showBanglish = team === "Digital Services";

  const tabs = [
    { key: "bangla", label: "Bangla", value: replies?.bangla },
    { key: "english", label: "English", value: replies?.english },
    ...(showBanglish ? [{ key: "banglish", label: "Banglish", value: replies?.banglish }] : []),
  ];

  const copy = async (key, value) => {
    if (!value) return;
    await navigator.clipboard.writeText(value);
    setCopied(key);
    toast.success("Reply copied to clipboard");
    setTimeout(() => setCopied(null), 1500);
  };

  return (
    <div className="bg-secondary/50 border border-border rounded-2xl p-4" data-testid="ready-reply-block">
      <div className="flex items-center justify-between mb-3">
        <h3 className="font-display font-semibold text-base">Ready Replies</h3>
        {!showBanglish && <span className="text-[10px] uppercase tracking-wider text-muted-foreground">Bangla & English</span>}
      </div>
      <Tabs defaultValue={tabs[0].key} className="w-full">
        <TabsList className="grid w-full" style={{ gridTemplateColumns: `repeat(${tabs.length},1fr)` }}>
          {tabs.map((t) => (
            <TabsTrigger key={t.key} value={t.key}
              className="data-[state=active]:bg-shohoz data-[state=active]:text-white"
              data-testid={`reply-tab-${t.key}`}>
              {t.label}
            </TabsTrigger>
          ))}
        </TabsList>
        {tabs.map((t) => (
          <TabsContent key={t.key} value={t.key} className="mt-3">
            <div className="relative">
              <div className="rounded-xl bg-card border border-border p-4 text-sm leading-relaxed min-h-[80px] whitespace-pre-line"
                data-testid={`reply-text-${t.key}`}>
                {t.value || <span className="text-muted-foreground italic">No {t.label} reply yet.</span>}
              </div>
              <Button size="sm" variant="secondary" onClick={() => copy(t.key, t.value)} disabled={!t.value}
                className="absolute top-2 right-2"
                data-testid={`reply-copy-${t.key}`} id={`copy-reply-${t.key}`}>
                {copied === t.key ? <Check size={14} className="mr-1" /> : <Copy size={14} className="mr-1" />}
                Copy
              </Button>
            </div>
          </TabsContent>
        ))}
      </Tabs>
    </div>
  );
}
```

### `/app/frontend/src/pages/Home.jsx`
```jsx
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import { Bus, Plane, Train, RefreshCw, Tag, Smartphone, ShieldCheck, Mail, Headphones, BookOpen, ArrowRight, Folder, Sparkles } from "lucide-react";
import { ShohozLogo } from "@/components/Logo";
import SearchBar from "@/components/SearchBar";
import { api } from "@/lib/api";

const ICONS = { Bus, Smartphone, ShieldCheck, Mail, Train, Headphones, BookOpen, Folder };
const QUICK = [
  { label: "Bus Service", icon: Bus, slug: "bus-inbound" },
  { label: "Air Ticket", icon: Plane, slug: "digital-services" },
  { label: "Train", icon: Train, slug: "br-inbound" },
  { label: "Refund & Cancel", icon: RefreshCw, q: "refund" },
  { label: "Offers & Campaigns", icon: Tag, q: "offer" },
];

export default function Home() {
  const [categories, setCategories] = useState([]);
  const [topics, setTopics] = useState([]);
  const nav = useNavigate();

  useEffect(() => {
    (async () => {
      const [c, t] = await Promise.all([api.get("/categories"), api.get("/topics")]);
      setCategories(c.data); setTopics(t.data);
    })();
  }, []);

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6">
      <section className="pt-16 pb-12 text-center">
        <div className="flex justify-center mb-6"><ShohozLogo size={72} animated withText={false} /></div>
        <motion.h1 initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.2, duration: 0.5 }}
          className="font-display text-4xl sm:text-5xl lg:text-6xl font-bold tracking-tight">
          Shohoz <span className="text-shohoz">Agent</span> Support Portal
        </motion.h1>
        <motion.p initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.35, duration: 0.6 }}
          className="mt-4 text-base sm:text-lg text-muted-foreground max-w-xl mx-auto">
          Everything you need to serve customers efficiently — policies, scripts and ready-replies in two clicks.
        </motion.p>
        <motion.div initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.45, duration: 0.5 }} className="mt-8">
          <SearchBar />
        </motion.div>

        <div className="mt-8 flex flex-wrap justify-center gap-2.5">
          {QUICK.map((q) => {
            const Icon = q.icon;
            const onClick = () => {
              if (q.slug) { const cat = categories.find((c) => c.slug === q.slug); if (cat) nav(`/categories/${cat.slug}`); }
              else if (q.q) nav(`/search?q=${encodeURIComponent(q.q)}`);
            };
            return (
              <button key={q.label} onClick={onClick}
                className="group flex items-center gap-2 px-4 py-2 rounded-full bg-card border border-border hover:border-shohoz hover:bg-shohoz/5 transition-all text-sm font-medium"
                data-testid={`quick-btn-${q.label.toLowerCase().replace(/[^a-z]+/g, "-")}`}>
                <Icon size={16} className="text-shohoz" />
                {q.label}
                <ArrowRight size={14} className="opacity-0 group-hover:opacity-100 transition-all" />
              </button>
            );
          })}
        </div>
      </section>

      <section className="py-12">
        <div className="flex items-end justify-between mb-6">
          <div>
            <div className="text-xs font-bold uppercase tracking-[0.2em] text-shohoz">Browse by Team</div>
            <h2 className="font-display text-2xl sm:text-3xl font-semibold mt-1">Knowledge Categories</h2>
          </div>
          <span className="text-sm text-muted-foreground">{categories.length} categories</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {categories.map((c, i) => {
            const Icon = ICONS[c.icon] || Folder;
            const count = topics.filter((t) => t.category_id === c.id).length;
            return (
              <motion.div key={c.id} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.05 * i, duration: 0.4 }}>
                <Link to={`/categories/${c.slug}`}
                  className="block soft-card p-6 hover:-translate-y-1 hover:border-shohoz/40 group"
                  data-testid={`category-card-${c.slug}`}>
                  <div className="w-11 h-11 rounded-xl bg-shohoz-light dark:bg-shohoz-dark/40 text-shohoz flex items-center justify-center mb-4 group-hover:scale-105 transition-transform">
                    <Icon size={22} />
                  </div>
                  <div className="font-display font-semibold text-lg">{c.name}</div>
                  <p className="text-sm text-muted-foreground mt-1 line-clamp-2">{c.description}</p>
                  <div className="mt-4 flex items-center justify-between text-xs">
                    <span className="text-muted-foreground">{count} topics</span>
                    <span className="text-shohoz font-medium flex items-center gap-1">Open <ArrowRight size={12} /></span>
                  </div>
                </Link>
              </motion.div>
            );
          })}
        </div>
      </section>

      <section className="py-10 pb-16">
        <div className="flex items-center gap-2 mb-5">
          <Sparkles size={18} className="text-shohoz" />
          <h2 className="font-display text-xl font-semibold">Recently Updated</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {topics.slice(0, 6).map((t) => (
            <Link key={t.id} to={`/topics/${t.id}`} className="soft-card p-5 hover:border-shohoz/40">
              <div className="flex flex-wrap gap-1 mb-2">
                {(t.tags || []).slice(0, 3).map((tag) => (
                  <span key={tag} className="text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-shohoz-light text-shohoz-dark dark:bg-shohoz-dark/50 dark:text-shohoz-light font-semibold">
                    {tag}
                  </span>
                ))}
              </div>
              <div className="font-display font-semibold">{t.title}</div>
              <p className="text-sm text-muted-foreground mt-1 line-clamp-2">{t.description}</p>
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}
```

### `/app/frontend/src/pages/Login.jsx`
```jsx
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "@/context/AuthContext";
import { ShohozLogo } from "@/components/Logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Loader2 } from "lucide-react";

export default function Login() {
  const { login } = useAuth();
  const nav = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault(); setErr(""); setLoading(true);
    const r = await login(email, password);
    setLoading(false);
    if (r.ok) nav("/"); else setErr(r.error);
  };

  return (
    <div className="min-h-[calc(100vh-200px)] flex items-center justify-center px-4 py-10">
      <div className="w-full max-w-md">
        <div className="flex justify-center mb-6"><ShohozLogo size={48} /></div>
        <div className="soft-card p-8">
          <h1 className="font-display text-2xl font-semibold tracking-tight">Welcome back</h1>
          <p className="text-sm text-muted-foreground mt-1">Sign in with your Shohoz agent credentials.</p>
          <form onSubmit={submit} className="mt-6 space-y-4">
            <div>
              <Label htmlFor="email">Email</Label>
              <Input id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)}
                placeholder="agent@shohoz.com" required data-testid="login-email-input" />
            </div>
            <div>
              <Label htmlFor="password">Password</Label>
              <Input id="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                required data-testid="login-password-input" />
            </div>
            {err && <div className="text-sm text-red-600 dark:text-red-400">{err}</div>}
            <Button type="submit" disabled={loading}
              className="w-full bg-shohoz hover:bg-shohoz-hover text-white"
              data-testid="login-submit-btn">
              {loading && <Loader2 size={16} className="mr-2 animate-spin" />} Sign in
            </Button>
          </form>
          <div className="text-xs text-muted-foreground mt-6 text-center">
            New agent? <Link to="/register" className="text-shohoz font-medium hover:underline">Create an account</Link>
          </div>
        </div>
        <div className="mt-4 text-[11px] text-center text-muted-foreground">
          Demo: <code>admin@shohoz.com</code> / <code>ShohozAdmin@2026</code>
        </div>
      </div>
    </div>
  );
}
```

### `/app/frontend/src/pages/Register.jsx`
```jsx
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "@/context/AuthContext";
import { ShohozLogo } from "@/components/Logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Loader2 } from "lucide-react";

const TEAMS = ["All", "Bus Inbound", "Digital Services", "BR NOC", "BR Email Support", "BR Inbound", "BPO", "Customer Service Guideline"];

export default function Register() {
  const { register } = useAuth();
  const nav = useNavigate();
  const [form, setForm] = useState({ name: "", email: "", password: "", team: "All" });
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault(); setErr(""); setLoading(true);
    const r = await register(form); setLoading(false);
    if (r.ok) nav("/"); else setErr(r.error);
  };

  return (
    <div className="min-h-[calc(100vh-200px)] flex items-center justify-center px-4 py-10">
      <div className="w-full max-w-md">
        <div className="flex justify-center mb-6"><ShohozLogo size={48} /></div>
        <div className="soft-card p-8">
          <h1 className="font-display text-2xl font-semibold tracking-tight">Create your agent account</h1>
          <p className="text-sm text-muted-foreground mt-1">Internal portal — Shohoz agents only.</p>
          <form onSubmit={submit} className="mt-6 space-y-4">
            <div><Label>Full name</Label>
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required /></div>
            <div><Label>Email</Label>
              <Input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></div>
            <div><Label>Password (min 6 chars)</Label>
              <Input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required minLength={6} /></div>
            <div>
              <Label>Team</Label>
              <Select value={form.team} onValueChange={(v) => setForm({ ...form, team: v })}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>{TEAMS.map((t) => <SelectItem key={t} value={t}>{t}</SelectItem>)}</SelectContent>
              </Select>
            </div>
            {err && <div className="text-sm text-red-600">{err}</div>}
            <Button type="submit" disabled={loading} className="w-full bg-shohoz hover:bg-shohoz-hover text-white">
              {loading && <Loader2 size={16} className="mr-2 animate-spin" />} Create account
            </Button>
          </form>
          <div className="text-xs text-muted-foreground mt-6 text-center">
            Already have an account? <Link to="/login" className="text-shohoz font-medium hover:underline">Sign in</Link>
          </div>
        </div>
      </div>
    </div>
  );
}
```

### `/app/frontend/src/pages/CategoryPage.jsx`
```jsx
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "@/lib/api";
import { ChevronLeft, FileText } from "lucide-react";

export default function CategoryPage() {
  const { slug } = useParams();
  const [cat, setCat] = useState(null);
  const [topics, setTopics] = useState([]);

  useEffect(() => {
    (async () => {
      const cats = (await api.get("/categories")).data;
      const c = cats.find((x) => x.slug === slug);
      setCat(c);
      if (c) setTopics((await api.get(`/topics?category_id=${c.id}`)).data);
    })();
  }, [slug]);

  if (!cat) return <div className="max-w-7xl mx-auto px-6 py-10 text-muted-foreground">Loading…</div>;

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-10">
      <Link to="/" className="inline-flex items-center text-sm text-muted-foreground hover:text-foreground mb-4">
        <ChevronLeft size={16} /> Back home
      </Link>
      <div className="text-xs font-bold uppercase tracking-[0.2em] text-shohoz">Category</div>
      <h1 className="font-display text-3xl sm:text-4xl font-bold mt-1">{cat.name}</h1>
      <p className="text-muted-foreground mt-2 max-w-2xl">{cat.description}</p>

      <div className="mt-8 grid grid-cols-1 md:grid-cols-2 gap-4">
        {topics.length === 0 && <div className="col-span-full text-sm text-muted-foreground">No topics in this category yet.</div>}
        {topics.map((t) => (
          <Link key={t.id} to={`/topics/${t.id}`}
            className="soft-card p-5 hover:-translate-y-0.5 hover:border-shohoz/40"
            data-testid={`topic-card-${t.id}`}>
            <div className="flex items-start gap-3">
              <div className="w-10 h-10 rounded-lg bg-shohoz-light dark:bg-shohoz-dark/40 text-shohoz flex items-center justify-center shrink-0">
                <FileText size={18} />
              </div>
              <div className="flex-1 min-w-0">
                <div className="font-display font-semibold">{t.title}</div>
                <p className="text-sm text-muted-foreground mt-1 line-clamp-2">{t.description}</p>
                <div className="flex flex-wrap gap-1 mt-2">
                  {(t.tags || []).map((tg) => (
                    <span key={tg} className="text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-shohoz-light text-shohoz-dark dark:bg-shohoz-dark/50 dark:text-shohoz-light font-semibold">{tg}</span>
                  ))}
                </div>
              </div>
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
```

### `/app/frontend/src/pages/TopicPage.jsx`
```jsx
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "@/lib/api";
import { ChevronLeft, AlertCircle, CheckCircle2, Star, StarOff } from "lucide-react";
import ReadyReplyTabs from "@/components/ReadyReplyTabs";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/context/AuthContext";
import { toast } from "sonner";

export default function TopicPage() {
  const { id } = useParams();
  const [topic, setTopic] = useState(null);
  const [favorited, setFavorited] = useState(false);
  const { user } = useAuth();

  useEffect(() => {
    (async () => {
      const { data } = await api.get(`/topics/${id}`);
      setTopic(data);
      if (user) {
        try { const fav = (await api.get("/favorites")).data;
          setFavorited(fav.favorites.some((f) => f.topic_id === id)); } catch {}
      }
    })();
  }, [id, user]);

  const toggleFav = async () => {
    if (!user) { toast.error("Login to save favorites"); return; }
    if (favorited) { await api.delete(`/favorites/${id}`); setFavorited(false); toast("Removed from favorites"); }
    else { await api.post(`/favorites/${id}`); setFavorited(true); toast.success("Saved to favorites"); }
  };

  if (!topic) return <div className="max-w-7xl mx-auto px-6 py-10 text-muted-foreground">Loading…</div>;

  return (
    <div className="max-w-3xl mx-auto px-4 sm:px-6 py-10">
      <Link to="/" className="inline-flex items-center text-sm text-muted-foreground hover:text-foreground mb-4">
        <ChevronLeft size={16} /> Back
      </Link>
      <div className="flex flex-wrap items-center gap-1 mb-3">
        {(topic.tags || []).map((t) => (
          <span key={t} className="text-[10px] uppercase tracking-wider px-2 py-0.5 rounded-md bg-shohoz-light text-shohoz-dark dark:bg-shohoz-dark/50 dark:text-shohoz-light font-bold">{t}</span>
        ))}
      </div>
      <div className="flex items-start justify-between gap-4">
        <h1 className="font-display text-3xl sm:text-4xl font-bold leading-tight">{topic.title}</h1>
        <Button variant={favorited ? "default" : "outline"} onClick={toggleFav}
          className={favorited ? "bg-shohoz hover:bg-shohoz-hover text-white" : ""}
          data-testid="favorite-toggle-btn">
          {favorited ? <Star size={16} className="mr-1.5 fill-current" /> : <StarOff size={16} className="mr-1.5" />}
          {favorited ? "Saved" : "Save"}
        </Button>
      </div>
      <p className="mt-4 text-base text-muted-foreground leading-relaxed">{topic.description}</p>

      {topic.steps?.length > 0 && (
        <section className="mt-8">
          <h2 className="font-display text-xl font-semibold mb-3">Step-by-step solution</h2>
          <ol className="space-y-2.5">
            {topic.steps.map((s, i) => (
              <li key={i} className="flex gap-3 items-start">
                <div className="shrink-0 w-7 h-7 rounded-full bg-shohoz/10 text-shohoz flex items-center justify-center text-xs font-bold">{i + 1}</div>
                <div className="text-sm leading-relaxed pt-1">{s}</div>
              </li>
            ))}
          </ol>
        </section>
      )}

      {topic.important_notes?.length > 0 && (
        <section className="mt-8">
          <h2 className="font-display text-xl font-semibold mb-3 flex items-center gap-2">
            <AlertCircle size={18} className="text-amber-600" /> Important notes
          </h2>
          <div className="space-y-2.5">
            {topic.important_notes.map((n, i) => (
              <div key={i} className="border-l-4 border-amber-500 bg-amber-50 dark:bg-amber-950/30 px-4 py-3 rounded-r-lg text-sm leading-relaxed">
                <CheckCircle2 size={14} className="inline -mt-0.5 mr-1.5 text-amber-600" />{n}
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="mt-8">
        <ReadyReplyTabs replies={topic.example_replies} team={user?.team || topic.team} />
      </section>
    </div>
  );
}
```

### `/app/frontend/src/pages/Favorites.jsx`
```jsx
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";
import { Star } from "lucide-react";

export default function FavoritesPage() {
  const { user } = useAuth();
  const [topics, setTopics] = useState([]);

  useEffect(() => {
    if (!user) return;
    (async () => { const { data } = await api.get("/favorites"); setTopics(data.topics); })();
  }, [user]);

  if (!user) return <div className="max-w-7xl mx-auto px-6 py-10 text-muted-foreground">Please login to view favorites.</div>;

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="font-display text-3xl font-bold flex items-center gap-2">
        <Star size={24} className="text-shohoz" /> Your Favorites
      </h1>
      <p className="text-muted-foreground mt-1 text-sm">Quick access to topics & replies you saved.</p>
      <div className="mt-6 grid grid-cols-1 md:grid-cols-2 gap-4">
        {topics.length === 0 && <div className="text-sm text-muted-foreground">No favorites yet.</div>}
        {topics.map((t) => (
          <Link key={t.id} to={`/topics/${t.id}`} className="soft-card p-5 hover:border-shohoz/40">
            <div className="font-display font-semibold">{t.title}</div>
            <p className="text-sm text-muted-foreground mt-1 line-clamp-2">{t.description}</p>
          </Link>
        ))}
      </div>
    </div>
  );
}
```

### `/app/frontend/src/pages/NoticesPage.jsx`
```jsx
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Megaphone, AlertTriangle, Info } from "lucide-react";

const levelMap = {
  urgent: { icon: AlertTriangle, cls: "border-red-500 bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-300" },
  important: { icon: Megaphone, cls: "border-amber-500 bg-amber-50 dark:bg-amber-950/30 text-amber-700 dark:text-amber-300" },
  general: { icon: Info, cls: "border-slate-300 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-300" },
};

export default function NoticesPage() {
  const [items, setItems] = useState([]);
  useEffect(() => { (async () => setItems((await api.get("/notices")).data))(); }, []);

  return (
    <div className="max-w-3xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="font-display text-3xl font-bold">All Notices</h1>
      <p className="text-sm text-muted-foreground mt-1">Latest updates, urgent alerts and policy changes.</p>
      <div className="mt-6 space-y-3">
        {items.length === 0 && <div className="text-sm text-muted-foreground">No notices yet.</div>}
        {items.map((n) => {
          const m = levelMap[n.level] || levelMap.general;
          const Icon = m.icon;
          return (
            <div key={n.id} className={`border-l-4 ${m.cls} rounded-r-xl p-4`}>
              <div className="flex items-center gap-2 text-xs uppercase tracking-wider font-bold">
                <Icon size={14} /> {n.level}
                <span className="ml-auto opacity-70 normal-case font-normal text-[11px]">
                  {n.created_at?.slice(0, 19).replace("T", " ")}
                </span>
              </div>
              <div className="mt-1 font-display font-semibold text-base text-foreground">{n.message}</div>
              {n.detail && <p className="mt-1 text-sm text-foreground/80 whitespace-pre-line">{n.detail}</p>}
            </div>
          );
        })}
      </div>
    </div>
  );
}
```

### `/app/frontend/src/pages/SearchPage.jsx`
```jsx
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "@/lib/api";
import SearchBar from "@/components/SearchBar";

export default function SearchPage() {
  const [params] = useSearchParams();
  const q = params.get("q") || "";
  const [topics, setTopics] = useState([]);

  useEffect(() => {
    if (!q) return;
    (async () => { const { data } = await api.get(`/search?q=${encodeURIComponent(q)}`); setTopics(data.topics); })();
  }, [q]);

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="font-display text-2xl font-bold">Search</h1>
      <div className="mt-4"><SearchBar size="lg" /></div>
      <div className="mt-6">
        <div className="text-sm text-muted-foreground mb-3">{q ? `${topics.length} results for "${q}"` : "Type to search…"}</div>
        <div className="space-y-2">
          {topics.map((t) => (
            <Link key={t.id} to={`/topics/${t.id}`} className="soft-card p-4 block hover:border-shohoz/40">
              <div className="font-medium">{t.title}</div>
              <p className="text-sm text-muted-foreground line-clamp-2">{t.description}</p>
            </Link>
          ))}
        </div>
      </div>
    </div>
  );
}
```

### `/app/frontend/src/pages/Admin.jsx`
```jsx
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter, DialogTrigger } from "@/components/ui/dialog";
import { Plus, Pencil, Trash2 } from "lucide-react";
import { toast } from "sonner";

const TEAMS = ["All", "Bus Inbound", "Digital Services", "BR NOC", "BR Email Support", "BR Inbound", "BPO", "Customer Service Guideline"];
const LEVELS = ["urgent", "important", "general"];

function emptyTopic(catId = "") {
  return { category_id: catId, title: "", description: "", steps: [],
    example_replies: { bangla: "", english: "", banglish: "" },
    important_notes: [], tags: [], team: "All" };
}

export default function Admin() {
  const { user } = useAuth();
  const [tab, setTab] = useState("topics");
  const [categories, setCategories] = useState([]);
  const [topics, setTopics] = useState([]);
  const [notices, setNotices] = useState([]);

  const load = async () => {
    const [c, t, n] = await Promise.all([api.get("/categories"), api.get("/topics"), api.get("/notices")]);
    setCategories(c.data); setTopics(t.data); setNotices(n.data);
  };
  useEffect(() => { load(); }, []);

  if (!user) return <div className="max-w-7xl mx-auto px-6 py-10">Please log in.</div>;
  if (user.role !== "admin")
    return <div className="max-w-7xl mx-auto px-6 py-10 text-red-600">Admin access required.</div>;

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="font-display text-3xl font-bold">Admin Panel</h1>
      <p className="text-sm text-muted-foreground mt-1">Manage topics, categories and notices.</p>
      <Tabs value={tab} onValueChange={setTab} className="mt-6">
        <TabsList>
          <TabsTrigger value="topics">Topics</TabsTrigger>
          <TabsTrigger value="categories">Categories</TabsTrigger>
          <TabsTrigger value="notices">Notices</TabsTrigger>
        </TabsList>
        <TabsContent value="topics" className="mt-6"><TopicsAdmin categories={categories} topics={topics} reload={load} /></TabsContent>
        <TabsContent value="categories" className="mt-6"><CategoriesAdmin categories={categories} reload={load} /></TabsContent>
        <TabsContent value="notices" className="mt-6"><NoticesAdmin notices={notices} reload={load} /></TabsContent>
      </Tabs>
    </div>
  );
}

function TopicsAdmin({ categories, topics, reload }) {
  const [editing, setEditing] = useState(null);
  const [open, setOpen] = useState(false);

  const startNew = () => { setEditing(emptyTopic(categories[0]?.id || "")); setOpen(true); };
  const startEdit = (t) => { setEditing({ ...t }); setOpen(true); };

  const save = async () => {
    try {
      const payload = { ...editing,
        steps: Array.isArray(editing.steps) ? editing.steps : String(editing.steps).split("\n").filter(Boolean),
        important_notes: Array.isArray(editing.important_notes) ? editing.important_notes : String(editing.important_notes).split("\n").filter(Boolean),
        tags: Array.isArray(editing.tags) ? editing.tags : String(editing.tags).split(",").map((s) => s.trim()).filter(Boolean),
      };
      if (editing.id) await api.put(`/topics/${editing.id}`, payload);
      else await api.post("/topics", payload);
      toast.success("Saved"); setOpen(false); reload();
    } catch (e) { toast.error(e.response?.data?.detail || "Failed"); }
  };
  const remove = async (id) => {
    if (!window.confirm("Delete topic?")) return;
    await api.delete(`/topics/${id}`); toast.success("Deleted"); reload();
  };

  return (
    <div>
      <div className="flex justify-between items-center mb-4">
        <div className="text-sm text-muted-foreground">{topics.length} topics</div>
        <Button onClick={startNew} className="bg-shohoz hover:bg-shohoz-hover text-white">
          <Plus size={16} className="mr-1" /> New topic
        </Button>
      </div>
      <div className="space-y-2">
        {topics.map((t) => (
          <div key={t.id} className="soft-card p-4 flex items-center justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="font-medium truncate">{t.title}</div>
              <div className="text-xs text-muted-foreground truncate">
                {categories.find((c) => c.id === t.category_id)?.name} · {t.team}
              </div>
            </div>
            <Button variant="ghost" size="icon" onClick={() => startEdit(t)}><Pencil size={16} /></Button>
            <Button variant="ghost" size="icon" onClick={() => remove(t.id)}><Trash2 size={16} className="text-red-600" /></Button>
          </div>
        ))}
      </div>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-auto">
          <DialogHeader><DialogTitle>{editing?.id ? "Edit topic" : "New topic"}</DialogTitle></DialogHeader>
          {editing && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <Label>Category</Label>
                  <Select value={editing.category_id} onValueChange={(v) => setEditing({ ...editing, category_id: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>{categories.map((c) => <SelectItem key={c.id} value={c.id}>{c.name}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div>
                  <Label>Team</Label>
                  <Select value={editing.team} onValueChange={(v) => setEditing({ ...editing, team: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>{TEAMS.map((t) => <SelectItem key={t} value={t}>{t}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
              </div>
              <div><Label>Title</Label>
                <Input value={editing.title} onChange={(e) => setEditing({ ...editing, title: e.target.value })} /></div>
              <div><Label>Description</Label>
                <Textarea value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} /></div>
              <div><Label>Steps (one per line)</Label>
                <Textarea value={Array.isArray(editing.steps) ? editing.steps.join("\n") : editing.steps}
                  onChange={(e) => setEditing({ ...editing, steps: e.target.value.split("\n") })} /></div>
              <div><Label>Important notes (one per line)</Label>
                <Textarea value={Array.isArray(editing.important_notes) ? editing.important_notes.join("\n") : editing.important_notes}
                  onChange={(e) => setEditing({ ...editing, important_notes: e.target.value.split("\n") })} /></div>
              <div><Label>Tags (comma separated)</Label>
                <Input value={Array.isArray(editing.tags) ? editing.tags.join(", ") : editing.tags}
                  onChange={(e) => setEditing({ ...editing, tags: e.target.value.split(",").map((s) => s.trim()) })} /></div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div><Label>Bangla reply</Label>
                  <Textarea value={editing.example_replies?.bangla || ""}
                    onChange={(e) => setEditing({ ...editing, example_replies: { ...editing.example_replies, bangla: e.target.value } })} /></div>
                <div><Label>English reply</Label>
                  <Textarea value={editing.example_replies?.english || ""}
                    onChange={(e) => setEditing({ ...editing, example_replies: { ...editing.example_replies, english: e.target.value } })} /></div>
                <div><Label>Banglish reply (Digital only)</Label>
                  <Textarea value={editing.example_replies?.banglish || ""}
                    onChange={(e) => setEditing({ ...editing, example_replies: { ...editing.example_replies, banglish: e.target.value } })} /></div>
              </div>
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button onClick={save} className="bg-shohoz hover:bg-shohoz-hover text-white">Save</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function CategoriesAdmin({ categories, reload }) {
  const [editing, setEditing] = useState(null);
  const [open, setOpen] = useState(false);

  const save = async () => {
    try {
      const payload = { name: editing.name, slug: editing.slug, icon: editing.icon || "Folder",
        description: editing.description || "", order: Number(editing.order) || 0 };
      if (editing.id) await api.put(`/categories/${editing.id}`, payload);
      else await api.post("/categories", payload);
      toast.success("Saved"); setOpen(false); reload();
    } catch (e) { toast.error(e.response?.data?.detail || "Failed"); }
  };
  const remove = async (id) => {
    if (!window.confirm("Delete category?")) return;
    await api.delete(`/categories/${id}`); reload();
  };

  return (
    <div>
      <div className="flex justify-end mb-4">
        <Dialog open={open} onOpenChange={setOpen}>
          <DialogTrigger asChild>
            <Button onClick={() => setEditing({ name: "", slug: "", icon: "Folder", description: "", order: 99 })}
              className="bg-shohoz hover:bg-shohoz-hover text-white">
              <Plus size={16} className="mr-1" /> New category
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader><DialogTitle>{editing?.id ? "Edit category" : "New category"}</DialogTitle></DialogHeader>
            {editing && (
              <div className="space-y-3">
                <Input placeholder="Name" value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} />
                <Input placeholder="Slug" value={editing.slug} onChange={(e) => setEditing({ ...editing, slug: e.target.value })} />
                <Input placeholder="Icon (Bus, Plane, Train…)" value={editing.icon} onChange={(e) => setEditing({ ...editing, icon: e.target.value })} />
                <Textarea placeholder="Description" value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} />
                <Input type="number" placeholder="Order" value={editing.order} onChange={(e) => setEditing({ ...editing, order: e.target.value })} />
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
              <Button className="bg-shohoz hover:bg-shohoz-hover text-white" onClick={save}>Save</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
      <div className="space-y-2">
        {categories.map((c) => (
          <div key={c.id} className="soft-card p-4 flex items-center gap-3">
            <div className="flex-1 min-w-0">
              <div className="font-medium">{c.name}</div>
              <div className="text-xs text-muted-foreground">/{c.slug} · order {c.order}</div>
            </div>
            <Button variant="ghost" size="icon" onClick={() => { setEditing({ ...c }); setOpen(true); }}><Pencil size={16} /></Button>
            <Button variant="ghost" size="icon" onClick={() => remove(c.id)}><Trash2 size={16} className="text-red-600" /></Button>
          </div>
        ))}
      </div>
    </div>
  );
}

function NoticesAdmin({ notices, reload }) {
  const [editing, setEditing] = useState(null);
  const [open, setOpen] = useState(false);

  const save = async () => {
    try {
      const payload = { message: editing.message, level: editing.level || "general", detail: editing.detail || "" };
      if (editing.id) await api.put(`/notices/${editing.id}`, payload);
      else await api.post("/notices", payload);
      toast.success("Saved"); setOpen(false); reload();
    } catch (e) { toast.error(e.response?.data?.detail || "Failed"); }
  };
  const remove = async (id) => {
    if (!window.confirm("Delete notice?")) return;
    await api.delete(`/notices/${id}`); reload();
  };

  return (
    <div>
      <div className="flex justify-end mb-4">
        <Dialog open={open} onOpenChange={setOpen}>
          <DialogTrigger asChild>
            <Button onClick={() => setEditing({ message: "", level: "general", detail: "" })}
              className="bg-shohoz hover:bg-shohoz-hover text-white">
              <Plus size={16} className="mr-1" /> New notice
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader><DialogTitle>{editing?.id ? "Edit notice" : "New notice"}</DialogTitle></DialogHeader>
            {editing && (
              <div className="space-y-3">
                <div><Label>Message</Label>
                  <Input value={editing.message} onChange={(e) => setEditing({ ...editing, message: e.target.value })} /></div>
                <div>
                  <Label>Level</Label>
                  <Select value={editing.level} onValueChange={(v) => setEditing({ ...editing, level: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>{LEVELS.map((l) => <SelectItem key={l} value={l}>{l}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div><Label>Detail</Label>
                  <Textarea value={editing.detail} onChange={(e) => setEditing({ ...editing, detail: e.target.value })} /></div>
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
              <Button className="bg-shohoz hover:bg-shohoz-hover text-white" onClick={save}>Save</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
      <div className="space-y-2">
        {notices.map((n) => (
          <div key={n.id} className="soft-card p-4 flex items-center gap-3">
            <span className={`text-[10px] uppercase font-bold px-2 py-0.5 rounded ${
              n.level === "urgent" ? "bg-red-100 text-red-700"
              : n.level === "important" ? "bg-amber-100 text-amber-700"
              : "bg-slate-100 text-slate-700"}`}>
              {n.level}
            </span>
            <div className="flex-1 truncate">{n.message}</div>
            <Button variant="ghost" size="icon" onClick={() => { setEditing({ ...n }); setOpen(true); }}><Pencil size={16} /></Button>
            <Button variant="ghost" size="icon" onClick={() => remove(n.id)}><Trash2 size={16} className="text-red-600" /></Button>
          </div>
        ))}
      </div>
    </div>
  );
}
```

### `/app/frontend/src/index.css`
```css
@tailwind base;
@tailwind components;
@tailwind utilities;

:root {
  --shohoz-green: #28a745;
  --shohoz-green-hover: #218838;
  --shohoz-green-light: #e9f5ec;
}

html, body {
  margin: 0; padding: 0;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  font-family: "Manrope", system-ui, sans-serif;
  background: #f8faf9;
  color: #0f172a;
}
.dark body { background: #020617; color: #f8fafc; }

h1, h2, h3, h4, h5, .font-display {
  font-family: "Work Sans", sans-serif;
  letter-spacing: -0.01em;
}

@layer base {
  :root {
    --background: 150 25% 98%; --foreground: 222 47% 11%;
    --card: 0 0% 100%; --card-foreground: 222 47% 11%;
    --popover: 0 0% 100%; --popover-foreground: 222 47% 11%;
    --primary: 134 61% 41%; --primary-foreground: 0 0% 100%;
    --secondary: 210 40% 96.1%; --secondary-foreground: 222 47% 11%;
    --muted: 210 40% 96.1%; --muted-foreground: 215 16% 47%;
    --accent: 210 40% 96.1%; --accent-foreground: 222 47% 11%;
    --destructive: 0 84% 60%; --destructive-foreground: 0 0% 100%;
    --border: 214 32% 91%; --input: 214 32% 91%; --ring: 134 61% 41%;
    --radius: 0.75rem;
  }
  .dark {
    --background: 222 47% 4%; --foreground: 210 40% 98%;
    --card: 222 47% 8%; --card-foreground: 210 40% 98%;
    --popover: 222 47% 8%; --popover-foreground: 210 40% 98%;
    --primary: 134 61% 45%; --primary-foreground: 0 0% 100%;
    --secondary: 217 33% 14%; --secondary-foreground: 210 40% 98%;
    --muted: 217 33% 14%; --muted-foreground: 215 20% 65%;
    --accent: 217 33% 14%; --accent-foreground: 210 40% 98%;
    --destructive: 0 63% 31%; --destructive-foreground: 210 40% 98%;
    --border: 217 33% 17%; --input: 217 33% 17%; --ring: 134 61% 45%;
  }
}

@layer base { * { @apply border-border; } body { @apply bg-background text-foreground; } }

::-webkit-scrollbar { width: 10px; height: 10px; }
::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 999px; }
.dark ::-webkit-scrollbar-thumb { background: #334155; }

.soft-card {
  @apply bg-card border border-border rounded-2xl shadow-sm hover:shadow-md transition-all duration-200;
}
```

### `/app/frontend/tailwind.config.js`
```js
/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: ["class"],
  content: ["./src/**/*.{js,jsx,ts,tsx}", "./public/index.html"],
  theme: {
    extend: {
      fontFamily: {
        display: ["Work Sans", "sans-serif"],
        sans: ["Manrope", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
      colors: {
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        card: { DEFAULT: "hsl(var(--card))", foreground: "hsl(var(--card-foreground))" },
        popover: { DEFAULT: "hsl(var(--popover))", foreground: "hsl(var(--popover-foreground))" },
        primary: { DEFAULT: "hsl(var(--primary))", foreground: "hsl(var(--primary-foreground))" },
        secondary: { DEFAULT: "hsl(var(--secondary))", foreground: "hsl(var(--secondary-foreground))" },
        muted: { DEFAULT: "hsl(var(--muted))", foreground: "hsl(var(--muted-foreground))" },
        accent: { DEFAULT: "hsl(var(--accent))", foreground: "hsl(var(--accent-foreground))" },
        destructive: { DEFAULT: "hsl(var(--destructive))", foreground: "hsl(var(--destructive-foreground))" },
        border: "hsl(var(--border))", input: "hsl(var(--input))", ring: "hsl(var(--ring))",
        shohoz: { DEFAULT: "#28a745", hover: "#218838", light: "#e9f5ec", dark: "#14532d" },
      },
      borderRadius: { lg: "var(--radius)", md: "calc(var(--radius) - 2px)", sm: "calc(var(--radius) - 4px)" },
    },
  },
  plugins: [require("tailwindcss-animate")],
};
```

### `/app/frontend/public/index.html`
```html
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <link rel="icon" href="data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='8' fill='%2328a745'/><text x='50%25' y='55%25' font-family='Work Sans,sans-serif' font-weight='800' font-size='18' fill='white' text-anchor='middle' dominant-baseline='middle'>S</text></svg>" />
    <meta name="viewport" content="width=device-width,initial-scale=1" />
    <meta name="theme-color" content="#28a745" />
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700&family=Work+Sans:wght@500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
    <title>Shohoz Agent Support Portal</title>
  </head>
  <body>
    <noscript>You need JavaScript to run the Shohoz Agent Support Portal.</noscript>
    <div id="root"></div>
  </body>
</html>
```

---

## 📦 Dependencies installed

**Backend** (`requirements.txt` — already had everything): `fastapi`, `motor`, `pymongo`, `bcrypt`, `pyjwt`, `python-dotenv`, `email-validator`.

**Frontend** (added via `yarn add`): `react-fast-marquee`, `framer-motion` (rest already in `package.json`).

---

## 🔑 Test Credentials

| Role  | Email                | Password           | Team             |
| ----- | -------------------- | ------------------ | ---------------- |
| Admin | `admin@shohoz.com`   | `ShohozAdmin@2026` | All              |
| Agent | `agent@shohoz.com`   | `ShohozAgent@2026` | Digital Services |

That's the complete codebase. The app is running at `https://shohoz-agent-hub.preview.emergentagent.com` with seed data already populated.
