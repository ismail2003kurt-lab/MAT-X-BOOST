
import "dotenv/config";
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import cookieParser from "cookie-parser";
import { neon } from "@neondatabase/serverless";
import { randomUUID } from "node:crypto";

const app = express();
const sql = neon(process.env.DATABASE_URL);

const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || "").toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";

if (!process.env.DATABASE_URL || !ADMIN_USERNAME ||
    ADMIN_PASSWORD.length < 12 || SESSION_SECRET.length < 32) {
  throw new Error("DATABASE_URL, ADMIN_USERNAME, ADMIN_PASSWORD ve SESSION_SECRET ayarlarını kontrol et.");
}

const isProd = process.env.NODE_ENV === "production";
app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "20kb" }));
app.use(cookieParser());
app.use(express.static("public"));

await sql`
CREATE TABLE IF NOT EXISTS users (
 id BIGSERIAL PRIMARY KEY,
 username VARCHAR(24) UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 created_at TIMESTAMPTZ DEFAULT NOW()
)`;

await sql`
CREATE TABLE IF NOT EXISTS promotion_requests (
 id BIGSERIAL PRIMARY KEY,
 instagram_username VARCHAR(30) NOT NULL,
 profile_url TEXT NOT NULL,
 status VARCHAR(20) DEFAULT 'pending',
 created_at TIMESTAMPTZ DEFAULT NOW()
)`;

const adminHash = await bcrypt.hash(ADMIN_PASSWORD, 12);
await sql`
INSERT INTO users (username,password_hash)
VALUES (${ADMIN_USERNAME},${adminHash})
ON CONFLICT (username) DO NOTHING
`;

const sessions = new Map();
const TTL = 7 * 24 * 60 * 60 * 1000;

function newSession(userId) {
 const token = randomUUID() + randomUUID();
 sessions.set(token, {
  userId,
  expires: Date.now() + TTL
 });
 return token;
}

function cookie(res, token) {
 res.cookie("matix_session", token, {
  httpOnly: true,
  secure: isProd,
  sameSite: "strict",
  maxAge: TTL,
  path: "/"
 });
}

async function auth(req,res,next) {
 try {
  const token = req.cookies.matix_session;
  const session = sessions.get(token);
  if (!session || session.expires < Date.now()) {
   sessions.delete(token);
   return res.status(401).json({error:"Giriş yapmalısın."});
  }
  const rows = await sql`
   SELECT id,username,created_at FROM users
   WHERE id=${session.userId}
  `;
  if (!rows.length) return res.status(401).json({error:"Oturum geçersiz."});
  req.user = rows[0];
  next();
 } catch(e) {
  next(e);
 }
}

const limiter = rateLimit({
 windowMs: 15 * 60 * 1000,
 limit: 10,
 standardHeaders: "draft-7",
 legacyHeaders: false
});

app.post("/api/register",limiter,async(req,res)=>{
 try {
  const username=String(req.body.username||"").trim().toLowerCase();
  const password=String(req.body.password||"");
  if(!/^[a-z0-9_]{3,24}$/.test(username))
   return res.status(400).json({error:"Geçersiz kullanıcı adı."});
  if(password.length<8||password.length>72)
   return res.status(400).json({error:"Şifre 8-72 karakter olmalı."});
  if(username===ADMIN_USERNAME)
   return res.status(403).json({error:"Bu kullanıcı adı ayrıcalıklı."});

  const hash=await bcrypt.hash(password,12);
  const rows=await sql`
   INSERT INTO users(username,password_hash)
   VALUES(${username},${hash})
   ON CONFLICT(username) DO NOTHING
   RETURNING id,username,created_at
  `;
  if(!rows.length)
   return res.status(409).json({error:"Kullanıcı adı alınmış."});

  cookie(res,newSession(rows[0].id));
  res.status(201).json({user:rows[0]});
 } catch(e) {
  console.error(e);
  res.status(500).json({error:"Kayıt başarısız."});
 }
});

app.post("/api/login",limiter,async(req,res)=>{
 try {
  const username=String(req.body.username||"").trim().toLowerCase();
  const password=String(req.body.password||"");
  const rows=await sql`
   SELECT id,username,password_hash,created_at
   FROM users WHERE username=${username}
  `;
  if(!rows.length || !(await bcrypt.compare(password,rows[0].password_hash)))
   return res.status(401).json({error:"Kullanıcı adı veya şifre hatalı."});

  cookie(res,newSession(rows[0].id));
  res.json({user:{
   id:rows[0].id,
   username:rows[0].username,
   created_at:rows[0].created_at
  }});
 } catch(e) {
  console.error(e);
  res.status(500).json({error:"Giriş başarısız."});
 }
});

app.post("/api/logout",(req,res)=>{
 sessions.delete(req.cookies.matix_session);
 res.clearCookie("matix_session",{
  httpOnly:true,secure:isProd,sameSite:"strict",path:"/"
 });
 res.json({success:true});
});

app.get("/api/me",auth,(req,res)=>{
 res.json({user:req.user});
});

app.post("/api/promotion",limiter,auth,async(req,res)=>{
 try {
  const username=String(req.body.username||"")
   .trim().replace(/^@/,"").toLowerCase();

  if(!/^[a-z0-9._]{1,30}$/.test(username))
   return res.status(400).json({error:"Geçersiz Instagram kullanıcı adı."});

  const profileUrl=`https://www.instagram.com/${username}/`;
  const rows=await sql`
   INSERT INTO promotion_requests
   (instagram_username,profile_url)
   VALUES(${username},${profileUrl})
   RETURNING id,instagram_username,profile_url,status,created_at
  `;
  res.status(201).json({success:true,request:rows[0]});
 } catch(e) {
  console.error(e);
  res.status(500).json({error:"Talep kaydedilemedi."});
 }
});

app.get("/api/admin/requests",auth,async(req,res)=>{
 if(req.user.username!==ADMIN_USERNAME)
  return res.status(403).json({error:"Yetkin yok."});

 const rows=await sql`
  SELECT id,instagram_username,profile_url,status,created_at
  FROM promotion_requests ORDER BY created_at DESC LIMIT 200
 `;
 res.json({requests:rows});
});

app.patch("/api/admin/requests/:id",auth,async(req,res)=>{
 if(req.user.username!==ADMIN_USERNAME)
  return res.status(403).json({error:"Yetkin yok."});

 const id=Number(req.params.id);
 const status=String(req.body.status||"");
 if(!Number.isSafeInteger(id)||id<1 ||
    !["pending","approved","rejected","completed"].includes(status))
  return res.status(400).json({error:"Geçersiz bilgi."});

 const rows=await sql`
  UPDATE promotion_requests SET status=${status}
  WHERE id=${id}
  RETURNING id,instagram_username,status
 `;
 if(!rows.length) return res.status(404).json({error:"Talep bulunamadı."});
 res.json({request:rows[0]});
});

app.get("/api/health",(req,res)=>res.json({ok:true}));

app.use((err,req,res,next)=>{
 console.error(err);
 res.status(500).json({error:"Sunucu hatası."});
});

const port=process.env.PORT||3000;
app.listen(port,()=>console.log("MATIX BOOST çalışıyor: "+port));
