import { DurableObject } from "cloudflare:workers";
import { connect } from "cloudflare:sockets";
import page from "./index.html";

export default {
  fetch(req, env) {
    if (new URL(req.url).pathname === "/")
      return new Response(page, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    return env.ROOM.get(env.ROOM.idFromName("main")).fetch(req);
  },
};

const json = (data, status = 200, headers = {}) => Response.json(data, { status, headers });
const fail = (detail, status = 400) => json({ detail }, status);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const random = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

async function hash(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100000 }, key, 256));
}

// Письмо по SMTP (Яндекс, порт 465) с паролем приложения.
// SMTP_HOST, SMTP_PORT, SMTP_USER и SMTP_PASS задаются секретами в панели Cloudflare.
// ВРЕМЕННО: пароль в коде. Репозиторий должен быть приватным.
const MAIL = {
  SMTP_HOST: "smtp.yandex.ru",
  SMTP_PORT: "465",
  SMTP_USER: "familychatlocal@yandex.ru",
  SMTP_PASS: "gdxgfthzyfaatbil",
};

async function sendCode(vars, email, code) {
  const env = { ...MAIL, ...vars };
  if (!env.SMTP_USER) return console.log(`КОД для ${email}: ${code}`);
  const socket = connect({ hostname: env.SMTP_HOST || "smtp.yandex.ru", port: Number(env.SMTP_PORT || 465) }, { secureTransport: "on" });
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = (t) => btoa(String.fromCharCode(...enc.encode(t)));
  let buf = "";
  async function step(line, expected) {
    if (line !== null) await writer.write(enc.encode(line + "\r\n"));
    // последняя строка ответа: "250 ...", промежуточные: "250-..."
    let end;
    while (!(end = /^(\d{3}) .*\r\n/m.exec(buf))) {
      const { value, done } = await reader.read();
      if (done) throw new Error("SMTP: соединение закрыто");
      buf += dec.decode(value);
    }
    buf = buf.slice(end.index + end[0].length);
    if (end[1] !== expected) throw new Error("SMTP: " + end[0].trim());
  }
  try {
    await step(null, "220");
    await step("EHLO messenger", "250");
    await step("AUTH PLAIN " + b64(`\0${env.SMTP_USER}\0${env.SMTP_PASS.replace(/\s/g, "")}`), "235");
    await step(`MAIL FROM:<${env.SMTP_USER}>`, "250");
    await step(`RCPT TO:<${email}>`, "250");
    await step("DATA", "354");
    await step([
      `From: <${env.SMTP_USER}>`, `To: <${email}>`,
      `Subject: =?UTF-8?B?${b64("Код регистрации")}?=`,
      `Date: ${new Date().toUTCString()}`, "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: base64",
      "", b64(`Твой код: ${code}`), ".",
    ].join("\r\n"), "250");
  } finally {
    await socket.close();
  }
}

export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, name TEXT, pw TEXT, salt TEXT,
        ok INTEGER DEFAULT 0, code TEXT, expires INTEGER, tries INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, email TEXT);
      CREATE TABLE IF NOT EXISTS grps(id INTEGER PRIMARY KEY, name TEXT, owner TEXT);
      CREATE TABLE IF NOT EXISTS members(gid INTEGER, email TEXT, PRIMARY KEY(gid, email));
      CREATE TABLE IF NOT EXISTS gmsgs(id INTEGER PRIMARY KEY, gid INTEGER, email TEXT, text TEXT, at INTEGER);
      CREATE TABLE IF NOT EXISTS profiles(email TEXT PRIMARY KEY, avatar TEXT);
      CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY, email TEXT, text TEXT, at INTEGER);`);
  }

  one(query, ...args) {
    return this.sql.exec(query, ...args).toArray()[0];
  }

  session(email) {
    const token = random(32);
    this.sql.exec("INSERT INTO sessions VALUES(?,?)", token, email);
    return json({}, 200, { "Set-Cookie": `s=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000` });
  }

  async fetch(req) {
    const url = new URL(req.url);
    const token = /(?:^|; )s=([0-9a-f]+)/.exec(req.headers.get("Cookie") || "")?.[1] || "";
    const user = this.one("SELECT u.name, u.email, u.rowid AS uid FROM sessions s JOIN users u USING(email) WHERE token=?", token);

    if (url.pathname === "/ws") {
      const origin = req.headers.get("Origin");
      if (!user || origin !== url.origin || req.headers.get("Upgrade") !== "websocket") return fail("Нужен вход", 401);
      const g = Number(url.searchParams.get("g"));
      if (!this.member(g, user.email)) return fail("Тебя нет в этой группе", 403);
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({ id: random(6), uid: user.uid, email: user.email, g, call: false });
      server.send(JSON.stringify({ type: "users", users: this.users(g) }));
      const last = this.sql.exec("SELECT u.rowid AS uid, m.text, m.at FROM gmsgs m JOIN users u USING(email) WHERE m.gid=? ORDER BY m.id DESC LIMIT 50", g).toArray();
      for (const m of last.reverse()) server.send(JSON.stringify({ type: "msg", ...m }));
      server.send(JSON.stringify({ type: "roster", list: this.roster(g) }));
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname === "/api/me") return user ? json({ uid: user.uid, name: user.name, avatar: this.one("SELECT avatar FROM profiles WHERE email=?", user.email)?.avatar }) : fail("Нужен вход", 401);
    if (url.pathname === "/api/groups") {
      if (!user) return fail("Нужен вход", 401);
      return json(this.sql.exec("SELECT g.id, g.name, g.owner=m.email AS mine, (SELECT text FROM gmsgs WHERE gid=g.id ORDER BY id DESC LIMIT 1) AS last FROM grps g JOIN members m ON m.gid=g.id WHERE m.email=?", user.email).toArray());
    }
    if (req.method !== "POST") return fail("Не найдено", 404);

    const body = await req.json().catch(() => ({}));
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (url.pathname === "/api/logout") {
      this.sql.exec("DELETE FROM sessions WHERE token=?", token);
      return json({});
    }
    if (url.pathname === "/api/group") {
      if (!user) return fail("Нужен вход", 401);
      const name = String(body.name || "").trim().slice(0, 30);
      if (!name) return fail("Введи название");
      const { id } = this.one("INSERT INTO grps(name,owner) VALUES(?,?) RETURNING id", name, user.email);
      this.sql.exec("INSERT INTO members VALUES(?,?)", id, user.email);
      return json({ id });
    }
    if (url.pathname === "/api/invite") {
      const g = Number(body.gid);
      if (!user || !this.one("SELECT 1 FROM grps WHERE id=? AND owner=?", g, user.email))
        return fail("Приглашать может только создатель группы", 403);
      if (!this.one("SELECT 1 FROM users WHERE email=? AND ok=1", email))
        return fail("Такой почты нет. Пусть друг сначала зарегистрируется");
      this.sql.exec("INSERT OR IGNORE INTO members VALUES(?,?)", g, email);
      this.broadcast(g, { type: "users", users: this.users(g) });
      return json({});
    }
    if (url.pathname === "/api/profile") {
      if (!user) return fail("Нужен вход", 401);
      const name = String(body.name || "").trim().slice(0, 24);
      const avatar = String(body.avatar || "");
      if (!name) return fail("Введи ник");
      if (avatar && (avatar.length > 40000 || !/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(avatar)))
        return fail("Не подходит картинка");
      this.sql.exec("UPDATE users SET name=? WHERE email=?", name, user.email);
      if (avatar) this.sql.exec("REPLACE INTO profiles VALUES(?,?)", user.email, avatar);
      for (const c of this.ctx.getWebSockets()) {
        const { g } = c.deserializeAttachment();
        this.broadcast(g, { type: "users", users: this.users(g) });
        this.broadcast(g, { type: "roster", list: this.roster(g) });
      }
      return json({});
    }

    if (url.pathname === "/api/register") {
      const name = String(body.name || "").trim().slice(0, 24);
      if (!/^[^\s<>@]+@[^\s<>@]+$/.test(email) || !name || password.length < 6)
        return fail("Проверь почту и ник, пароль не короче 6 символов");
      const salt = random(16);
      const pw = await hash(password, salt);
      const old = this.one("SELECT ok, expires FROM users WHERE email=?", email);
      if (old?.ok) return fail("Эта почта уже зарегистрирована, войди");
      if (old && old.expires - Date.now() > 540000) return fail("Подожди минуту перед новым кодом", 429);
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
      this.sql.exec("REPLACE INTO users VALUES(?,?,?,?,0,?,?,0)", email, name, pw, salt, code, Date.now() + 600000);
      try {
        await sendCode(this.env, email, code);
      } catch (e) {
        console.log(e.message);
        this.sql.exec("DELETE FROM users WHERE email=? AND ok=0", email);
        return fail("Не получилось отправить письмо", 502);
      }
      return json({});
    }
    if (url.pathname === "/api/verify") {
      const row = this.one("SELECT code, expires, tries FROM users WHERE email=? AND ok=0", email);
      if (!row || row.expires < Date.now() || row.tries >= 5) return fail("Код устарел, запроси новый");
      this.sql.exec("UPDATE users SET tries=tries+1 WHERE email=?", email);
      if (row.code !== String(body.code || "").trim()) return fail("Неверный код");
      this.sql.exec("UPDATE users SET ok=1, code=NULL WHERE email=?", email);
      return this.session(email);
    }
    if (url.pathname === "/api/login") {
      const row = this.one("SELECT pw, salt FROM users WHERE email=? AND ok=1", email);
      if (!row || row.pw !== (await hash(password, row.salt))) return fail("Неверная почта или пароль");
      return this.session(email);
    }
    return fail("Не найдено", 404);
  }

  member(g, email) {
    return this.one("SELECT 1 FROM members WHERE gid=? AND email=?", g, email);
  }

  users(g) {
    const rows = this.sql.exec("SELECT u.rowid AS uid, u.name, p.avatar FROM members m JOIN users u USING(email) LEFT JOIN profiles p USING(email) WHERE m.gid=?", g).toArray();
    return Object.fromEntries(rows.map((r) => [r.uid, { name: r.name, avatar: r.avatar }]));
  }

  roster(g, skip) {
    return this.ctx.getWebSockets().filter((c) => c !== skip)
      .map((c) => c.deserializeAttachment()).filter((a) => a.call && a.g === g).map((a) => ({ id: a.id, uid: a.uid }));
  }

  broadcast(g, data, skip) {
    for (const c of this.ctx.getWebSockets()) {
      if (c !== skip && c.deserializeAttachment().g === g) try { c.send(JSON.stringify(data)); } catch {}
    }
  }

  webSocketMessage(ws, raw) {
    let d;
    try { d = JSON.parse(raw); } catch { return; }
    const me = ws.deserializeAttachment();
    if (d.type === "msg") {
      const text = String(d.text || "").trim().slice(0, 2000);
      if (!text) return;
      const at = Date.now();
      this.sql.exec("INSERT INTO gmsgs(gid,email,text,at) VALUES(?,?,?,?)", me.g, me.email, text, at);
      this.broadcast(me.g, { type: "msg", uid: me.uid, text, at });
    } else if (d.type === "join" || d.type === "leave") {
      const peers = this.roster(me.g, ws).map((p) => p.id);
      ws.serializeAttachment({ ...me, call: d.type === "join" });
      if (d.type === "join") ws.send(JSON.stringify({ type: "peers", ids: peers }));
      this.broadcast(me.g, { type: "roster", list: this.roster(me.g) });
    } else if (d.type === "signal" && me.call) {
      const to = this.ctx.getWebSockets().find((c) => c.deserializeAttachment().id === d.to && c.deserializeAttachment().g === me.g);
      if (to) to.send(JSON.stringify({ type: "signal", from: me.id, data: d.data }));
    }
  }

  webSocketClose(ws) {
    const { g } = ws.deserializeAttachment();
    this.broadcast(g, { type: "roster", list: this.roster(g, ws) }, ws);
  }

  webSocketError(ws) {
    this.webSocketClose(ws);
  }
}
