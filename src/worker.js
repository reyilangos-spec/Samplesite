const COOKIE = "aks_session";
const SESSION_DAYS = 7;
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
});
const fail = (message, status = 400) => json({ error: message }, status);
const uid = () => crypto.randomUUID();
const encoder = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = (bytes) => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
async function digest(value) {
  return hex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return b64(bits);
}
function cookie(token, maxAge = SESSION_DAYS * 86400) {
  return `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}
function getCookie(request, name) {
  const part = (request.headers.get("Cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return part ? part.slice(name.length + 1) : "";
}
function validDate(s) { return /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s + "T00:00:00Z")) && new Date(s + "T00:00:00Z").toISOString().slice(0,10) === s; }
function isSunday(s) { return new Date(s + "T00:00:00Z").getUTCDay() === 0; }
function validMonth(s) { return /^\d{4}-(0[1-9]|1[0-2])$/.test(s); }
async function body(request) { try { return await request.json(); } catch { return null; } }
async function currentUser(request, env) {
  const token = getCookie(request, COOKIE);
  if (!token) return null;
  const tokenHash = await digest(token);
  const row = await env.DB.prepare(`SELECT u.id,u.username,u.email,u.role,u.active,u.default_quota_minutes,u.avatar_data
    FROM sessions s JOIN users u ON u.id=s.user_id
    WHERE s.token_hash=? AND s.expires_at > datetime('now') AND u.active=1`).bind(tokenHash).first();
  return row || null;
}
function publicUser(u) {
  return { id:u.id, username:u.username, email:u.email, role:u.role, defaultQuotaMinutes:u.default_quota_minutes, avatarData:u.avatar_data || null };
}
async function requireOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try { return new URL(origin).host === new URL(request.url).host; } catch { return false; }
}
async function requireUser(request, env) {
  const user = await currentUser(request, env);
  return user || null;
}
async function api(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;
  if (["POST","PUT","PATCH","DELETE"].includes(method) && !(await requireOrigin(request))) return fail("Request origin could not be verified.", 403);

  if (path === "/api/register" && method === "POST") {
    const b = await body(request);
    if (!b || typeof b.username !== "string" || typeof b.email !== "string" || typeof b.password !== "string") return fail("Enter a username, email, and password.");
    const username = b.username.trim();
    const email = b.email.trim().toLowerCase();
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return fail("Username must be 3–32 characters and use letters, numbers, dot, underscore, or hyphen.");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return fail("Enter a valid email address.");
    if (b.password.length < 12 || b.password.length > 128) return fail("Password must be at least 12 characters.");
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await passwordHash(b.password, salt);
    try {
      await env.DB.prepare("INSERT INTO users (id,username,email,password_hash,password_salt) VALUES (?,?,?,?,?)")
        .bind(uid(), username, email, hash, salt).run();
    } catch (e) { return fail("That username or email is already registered.", 409); }
    return json({ message:"Account created. Please sign in." }, 201);
  }

  if (path === "/api/login" && method === "POST") {
    const b = await body(request);
    if (!b || typeof b.username !== "string" || typeof b.password !== "string") return fail("Enter your username and password.");
    const user = await env.DB.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE").bind(b.username.trim()).first();
    if (!user || !user.active) return fail("Incorrect username or password, or account is inactive.", 401);
    const hash = await passwordHash(b.password, user.password_salt);
    if (hash !== user.password_hash) return fail("Incorrect username or password.", 401);
    const token = b64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=/g,"");
    const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString().slice(0,19).replace("T"," ");
    await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES (?,?,?)")
      .bind(await digest(token), user.id, expires).run();
    return json({ user:publicUser(user) }, 200, { "set-cookie":cookie(token) });
  }

  if (path === "/api/logout" && method === "POST") {
    const token = getCookie(request, COOKIE);
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(token)).run();
    return json({ message:"Signed out." }, 200, { "set-cookie":cookie("",0) });
  }

  if (path === "/api/bootstrap-admin" && method === "POST") {
    if (!env.ADMIN_SETUP_SECRET) return fail("Admin setup is not enabled. Configure ADMIN_SETUP_SECRET first.", 503);
    const b = await body(request);
    if (!b || b.secret !== env.ADMIN_SETUP_SECRET) return fail("Invalid setup secret.", 403);
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first();
    if (count.n > 0) return fail("An administrator already exists.", 409);
    const username = String(b.username || "").trim(), email = String(b.email || "").trim().toLowerCase(), password = String(b.password || "");
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12 || password.length > 128) return fail("Provide a valid username, email, and password of at least 12 characters.");
    const salt = b64(crypto.getRandomValues(new Uint8Array(16))), hash = await passwordHash(password,salt);
    try {
      await env.DB.prepare("INSERT INTO users(id,username,email,password_hash,password_salt,role) VALUES(?,?,?,?,?,'admin')")
        .bind(uid(),username,email,hash,salt).run();
    } catch { return fail("That username or email is already in use.",409); }
    return json({ message:"Administrator created. Sign in using the login form." },201);
  }

  const user = await requireUser(request, env);
  if (path === "/api/me" && method === "GET") return user ? json({user:publicUser(user)}) : fail("Please sign in.",401);
  if (!user) return fail("Please sign in.", 401);

  if (path === "/api/profile" && method === "PATCH") {
    const b = await body(request);
    if (!b || typeof b.currentPassword !== "string" || !b.currentPassword) return fail("Enter your current password to confirm profile changes.");
    const stored = await env.DB.prepare("SELECT password_hash,password_salt FROM users WHERE id=?").bind(user.id).first();
    const currentHash = await passwordHash(b.currentPassword, stored.password_salt);
    if (currentHash !== stored.password_hash) return fail("Your current password is incorrect.", 403);
    const updates = [];
    if (b.username !== undefined) {
      const username = String(b.username).trim();
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return fail("Username must be 3–32 characters and use letters, numbers, dot, underscore, or hyphen.");
      updates.push({sql:"UPDATE users SET username=? WHERE id=?",args:[username,user.id]});
    }
    if (b.email !== undefined) {
      const email = String(b.email).trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return fail("Enter a valid email address.");
      updates.push({sql:"UPDATE users SET email=? WHERE id=?",args:[email,user.id]});
    }
    if (b.newPassword !== undefined && b.newPassword !== "") {
      if (typeof b.newPassword !== "string" || b.newPassword.length < 12 || b.newPassword.length > 128) return fail("New password must be 12–128 characters.");
      const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
      const hash = await passwordHash(b.newPassword,salt);
      updates.push({sql:"UPDATE users SET password_hash=?,password_salt=? WHERE id=?",args:[hash,salt,user.id]});
    }
    if (b.avatarData !== undefined) {
      if (b.avatarData !== null) {
        if (typeof b.avatarData !== "string" || !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+=*$/.test(b.avatarData) || b.avatarData.length > 410000) return fail("Profile photo must be PNG, JPG, or WebP and no larger than 300 KB.");
      }
      updates.push({sql:"UPDATE users SET avatar_data=? WHERE id=?",args:[b.avatarData,user.id]});
    }
    if (!updates.length) return fail("No profile changes were provided.");
    try {
      await env.DB.batch(updates.map(x=>env.DB.prepare(x.sql).bind(...x.args)));
    } catch { return fail("That username or email is already being used by another account.",409); }
    const updated = await env.DB.prepare("SELECT id,username,email,role,default_quota_minutes,avatar_data FROM users WHERE id=?").bind(user.id).first();
    return json({user:publicUser(updated),message:"Profile updated."});
  }

  if (path === "/api/settings" && method === "PATCH") {
    const b = await body(request);
    const quota = Number(b?.defaultQuotaMinutes);
    if (!Number.isInteger(quota) || quota < 0 || quota > 100000) return fail("Default quota must be between 0 and 100,000 minutes.");
    await env.DB.prepare("UPDATE users SET default_quota_minutes=? WHERE id=?").bind(quota,user.id).run();
    return json({defaultQuotaMinutes:quota});
  }

  if (path === "/api/data" && method === "GET") {
    const month = url.searchParams.get("month") || "";
    if (!validMonth(month)) return fail("Month must use YYYY-MM format.");
    const start = month + "-01";
    const [entries, unlocked, override] = await Promise.all([
      env.DB.prepare("SELECT work_date,minutes,note FROM entries WHERE user_id=? AND work_date LIKE ? ORDER BY work_date").bind(user.id,month+"-%").all(),
      env.DB.prepare("SELECT work_date FROM unlocked_sundays WHERE user_id=? AND work_date LIKE ?").bind(user.id,month+"-%").all(),
      env.DB.prepare("SELECT quota_minutes FROM month_quotas WHERE user_id=? AND month=?").bind(user.id,month).first()
    ]);
    return json({month,entries:entries.results,unlockedSundays:unlocked.results.map(x=>x.work_date),
      quotaMinutes:override ? override.quota_minutes : user.default_quota_minutes,
      isMonthOverride:!!override,defaultQuotaMinutes:user.default_quota_minutes});
  }

  if (path === "/api/entry" && method === "PUT") {
    const b = await body(request);
    const date = b?.date, minutes = Number(b?.minutes), note = typeof b?.note === "string" ? b.note.trim() : "";
    if (!validDate(date) || !Number.isInteger(minutes) || minutes < 0 || minutes > 1440 || note.length > 500) return fail("Check the date, time (0–24 hours), and note (maximum 500 characters).");
    if (isSunday(date)) {
      const unlocked = await env.DB.prepare("SELECT 1 FROM unlocked_sundays WHERE user_id=? AND work_date=?").bind(user.id,date).first();
      if (!unlocked) return fail("This Sunday is locked. Unlock it before adding time.",403);
    }
    if (minutes === 0 && !note) {
      await env.DB.prepare("DELETE FROM entries WHERE user_id=? AND work_date=?").bind(user.id,date).run();
    } else {
      await env.DB.prepare(`INSERT INTO entries(id,user_id,work_date,minutes,note) VALUES(?,?,?,?,?)
        ON CONFLICT(user_id,work_date) DO UPDATE SET minutes=excluded.minutes,note=excluded.note,updated_at=datetime('now')`)
        .bind(uid(),user.id,date,minutes,note).run();
    }
    return json({message:"Entry saved."});
  }

  if (path === "/api/sunday/unlock" && method === "POST") {
    const b = await body(request);
    if (!validDate(b?.date) || !isSunday(b.date)) return fail("Select a valid Sunday.");
    await env.DB.prepare("INSERT OR IGNORE INTO unlocked_sundays(user_id,work_date) VALUES(?,?)").bind(user.id,b.date).run();
    return json({message:"Sunday unlocked."});
  }
  if (path === "/api/sunday/lock" && method === "POST") {
    const b = await body(request);
    if (!validDate(b?.date) || !isSunday(b.date)) return fail("Select a valid Sunday.");
    await env.DB.prepare("DELETE FROM unlocked_sundays WHERE user_id=? AND work_date=?").bind(user.id,b.date).run();
    return json({message:"Sunday locked."});
  }

  if (path === "/api/quota" && method === "PUT") {
    const b = await body(request), month = b?.month, quota = Number(b?.quotaMinutes);
    if (!validMonth(month) || !Number.isInteger(quota) || quota < 0 || quota > 100000) return fail("Enter a valid month and quota.");
    await env.DB.prepare(`INSERT INTO month_quotas(user_id,month,quota_minutes) VALUES(?,?,?)
      ON CONFLICT(user_id,month) DO UPDATE SET quota_minutes=excluded.quota_minutes,updated_at=datetime('now')`)
      .bind(user.id,month,quota).run();
    return json({message:"Monthly quota saved."});
  }

  if (path === "/api/admin/users" && method === "GET") {
    if (user.role !== "admin") return fail("Administrator access required.",403);
    const result = await env.DB.prepare("SELECT id,username,email,role,active,default_quota_minutes,created_at FROM users ORDER BY created_at DESC").all();
    return json({users:result.results});
  }
  if (path.startsWith("/api/admin/employees/") && path.endsWith("/data") && method === "GET") {
    if (user.role !== "admin") return fail("Administrator access required.",403);
    const parts = path.split("/");
    const targetId = parts[4];
    const month = url.searchParams.get("month") || "";
    if (!targetId || !validMonth(month)) return fail("Employee and valid month are required.");
    const target = await env.DB.prepare("SELECT id,username,default_quota_minutes FROM users WHERE id=? AND role='employee'").bind(targetId).first();
    if (!target) return fail("Employee not found.",404);
    const [entries, unlocked, override] = await Promise.all([
      env.DB.prepare("SELECT work_date,minutes,note FROM entries WHERE user_id=? AND work_date LIKE ? ORDER BY work_date").bind(targetId,month+"-%").all(),
      env.DB.prepare("SELECT work_date FROM unlocked_sundays WHERE user_id=? AND work_date LIKE ?").bind(targetId,month+"-%").all(),
      env.DB.prepare("SELECT quota_minutes FROM month_quotas WHERE user_id=? AND month=?").bind(targetId,month).first()
    ]);
    return json({month,employee:{id:target.id,username:target.username},entries:entries.results,unlockedSundays:unlocked.results.map(x=>x.work_date),
      quotaMinutes:override ? override.quota_minutes : target.default_quota_minutes,
      isMonthOverride:!!override,defaultQuotaMinutes:target.default_quota_minutes});
  }
  if (path.startsWith("/api/admin/users/") && method === "PATCH") {
    if (user.role !== "admin") return fail("Administrator access required.",403);
    const targetId = path.split("/").pop(), b = await body(request);
    if (!targetId || targetId === user.id) return fail("You cannot change your own account here.");
    const target = await env.DB.prepare("SELECT id FROM users WHERE id=?").bind(targetId).first();
    if (!target) return fail("User not found.",404);
    const updates = [];
    if (typeof b?.active === "boolean") updates.push(env.DB.prepare("UPDATE users SET active=? WHERE id=?").bind(b.active?1:0,targetId));
    if (b?.role === "admin" || b?.role === "employee") updates.push(env.DB.prepare("UPDATE users SET role=? WHERE id=?").bind(b.role,targetId));
    if (!updates.length) return fail("No valid account changes provided.");
    await env.DB.batch(updates);
    if (b?.active === false) await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(targetId).run();
    return json({message:"Account updated."});
  }
  if (path.startsWith("/api/admin/users/") && method === "DELETE") {
    if (user.role !== "admin") return fail("Administrator access required.",403);
    const targetId = path.split("/").pop();
    if (!targetId || targetId === user.id) return fail("You cannot delete your own account.");
    await env.DB.prepare("DELETE FROM users WHERE id=?").bind(targetId).run();
    return json({message:"Account and associated records deleted."});
  }
  return fail("API route not found.",404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try { return await api(request,env); }
      catch (error) { console.error("API error details", error?.name || "UnknownError", error?.message || String(error), error?.stack || "No stack available"); return fail("A server error occurred. Check Worker logs for details.",500); }
    }
    return env.ASSETS.fetch(request);
  }
};
