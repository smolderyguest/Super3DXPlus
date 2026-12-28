// The admin page (/admin) and its calls (/admin/api/...).
// Who may use it: the owner, with the Worker's ADMIN_KEY secret (`npx wrangler secret put ADMIN_KEY`, 24 characters or more), and moderators, each
// with a key the owner makes on the page (kept as its SHA-256, shown once). Every call sends "Authorization: Admin <key>".
// A moderator looks and reviews: the crowns, the cards, the names to look at, a run to download; marks a name as fine, reports a card to the owner,
// removes a crown with a reason (its ghost is kept). Only the owner gives a removed crown back, deletes a card's runs, bans, and makes or removes moderators. Everything done is in the log.
import { AREAS, Answer, COURSES, crownDecayColumn, crownHours, fail, ghostRow, json, sha256hex, taBoard, taKey } from "./common.js";
import { CARS } from "./cars.js";
import { nameText, fold } from "./names.js";
import { PAGE, SCRIPT, STYLE } from "./adminpage.js";
import { alert, gateForget, relaySet, relayStatus, setSetting, settings } from "./relay.js";

const now = () => Math.floor(Date.now() / 1000);
const HEX64 = /^[0-9a-f]{64}$/;

// the page's own files, with a strict policy: nothing from elsewhere, no inline script
const SECURITY = {
  "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};
const file = (body, type) => new Response(body, { headers: { "content-type": type, ...SECURITY } });

// constant-time comparison of two hex strings of one length
function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// ---- guessing keys: each client (a keyed hash of its address that changes every day: no address is kept) gets FAIL_MAX wrong keys in
// FAIL_WINDOW, then is locked out, for longer each time (up to a day); every client together gets GLOBAL_MAX wrong keys in GLOBAL_WINDOW, then
// signing in is closed for everyone for that long (the owner still has wrangler). Every call is also rate limited (ADMIN_LIMIT, wrangler.toml).
// The keys themselves are 160 random bits, so this is a backstop, not the defence.
const FAIL_MAX = 5,
  FAIL_WINDOW = 15 * 60,
  LOCK_FIRST = 15 * 60,
  LOCK_MAX = 24 * 3600,
  GLOBAL_MAX = 50,
  GLOBAL_WINDOW = 10 * 60;
async function clientTag(req, env) {
  const day = Math.floor(Date.now() / 86400000);
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode("s3dx-admin-client|" + (env.ADMIN_KEY || "") + "|" + day), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const ip = req.headers.get("cf-connecting-ip") || "local";
  const s = new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(ip)));
  return [...s.slice(0, 12)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const locked = (secs) => {
  const r = json({ error: "too many wrong keys: try again in " + Math.ceil(secs / 60) + " min", retry: secs }, 429);
  r.headers.set("retry-after", String(secs));
  throw new Answer(r);
};
async function who(req, env) {
  const t = now();
  const tag = await clientTag(req, env);
  if (env.ADMIN_LIMIT) {
    const { success } = await env.ADMIN_LIMIT.limit({ key: tag });
    if (!success) fail(429, "slow down");
  }
  const row = await env.DB.prepare("SELECT n, first, until, locks FROM admin_fail WHERE tag = ?1").bind(tag).first();
  if (row && row.until > t) locked(row.until - t);
  const g = await env.DB.prepare("SELECT until FROM admin_fail WHERE tag = '*'").first();
  if (g && g.until > t) locked(g.until - t);

  const m = /^Admin (\S{16,200})$/.exec(req.headers.get("authorization") || "");
  const h = m ? await sha256hex(m[1]) : "";
  let u = null;
  if (m && env.ADMIN_KEY && env.ADMIN_KEY.length >= 24 && same(h, await sha256hex(env.ADMIN_KEY))) u = { role: "owner", name: "owner" };
  else if (m) {
    const mod = await env.DB.prepare("SELECT id, name FROM mods WHERE key_hash = ?1").bind(h).first();
    if (mod) u = { role: "mod", name: mod.name, id: mod.id };
  }
  if (u) {
    if (row) await env.DB.prepare("UPDATE admin_fail SET n = 0 WHERE tag = ?1").bind(tag).run(); // (its lock count stays for the day)
    return u;
  }
  if (!m) fail(401, "no key");
  // a wrong key: counted, for the client and for everyone
  await env.DB.prepare("DELETE FROM admin_fail WHERE until < ?1 AND first < ?2").bind(t, t - 86400).run();
  const fresh = !row || t - row.first > FAIL_WINDOW;
  const n = fresh ? 1 : row.n + 1;
  let until = 0,
    locks = row ? row.locks : 0;
  if (n >= FAIL_MAX) {
    until = t + Math.min(LOCK_MAX, LOCK_FIRST * 2 ** locks);
    locks++;
  }
  await env.DB.prepare(
    "INSERT INTO admin_fail (tag, n, first, until, locks) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (tag) DO UPDATE SET n = ?2, first = ?3, until = ?4, locks = ?5"
  )
    .bind(tag, until ? 0 : n, fresh || until ? t : row.first, until, locks)
    .run();
  if (until) await log(env, { role: "system", name: "" }, `a client was locked out for ${Math.round((until - t) / 60)} min after ${FAIL_MAX} wrong keys`);
  const all = await env.DB.prepare("SELECT n, first FROM admin_fail WHERE tag = '+'").first();
  const gn = all && t - all.first <= GLOBAL_WINDOW ? all.n + 1 : 1;
  await env.DB.prepare("INSERT INTO admin_fail (tag, n, first, until, locks) VALUES ('+', ?1, ?2, 0, 0) ON CONFLICT (tag) DO UPDATE SET n = ?1, first = ?2")
    .bind(gn, gn === 1 ? t : all.first)
    .run();
  if (gn >= GLOBAL_MAX) {
    await env.DB.prepare("INSERT INTO admin_fail (tag, n, first, until, locks) VALUES ('*', 0, ?1, ?2, 0) ON CONFLICT (tag) DO UPDATE SET first = ?1, until = ?2")
      .bind(t, t + GLOBAL_WINDOW)
      .run();
    await env.DB.prepare("UPDATE admin_fail SET n = 0, first = ?1 WHERE tag = '+'").bind(t).run();
    await log(env, { role: "system", name: "" }, `signing in closed for ${GLOBAL_WINDOW / 60} min: ${GLOBAL_MAX} wrong keys from all clients`);
  }
  await new Promise((r) => setTimeout(r, 400)); // (a wrong key answers slowly)
  if (until) locked(until - t);
  fail(401, "wrong key");
}
const ownerOnly = (u) => {
  if (u.role !== "owner") fail(403, "the owner's only");
};
async function log(env, u, what) {
  await env.DB.prepare("INSERT INTO audit (at, who, what) VALUES (?1, ?2, ?3)").bind(now(), (u.role === "owner" ? "owner" : u.role === "system" ? "server" : "mod " + u.name).slice(0, 60), what.slice(0, 300)).run();
}
async function input(req) {
  const t = await req.text();
  if (t.length > 4096) fail(413, "too big");
  try {
    return JSON.parse(t || "{}");
  } catch {
    fail(400, "bad JSON");
  }
}
const cardId = (v) => {
  if (typeof v !== "string" || !HEX64.test(v)) fail(400, "bad card");
  return v;
};

const whoName = (u) => (u.role === "owner" ? "owner" : u.role === "system" ? "server" : "mod " + u.name).slice(0, 60);

// a crown taken away: kept in crowns_removed with its holder's ghost row and a copy of the run (removed/<id>), so the owner can give it back
async function removeCrown(env, u, area, reason) {
  await crownDecayColumn(env);
  const c = await env.DB.prepare("SELECT * FROM crowns WHERE area = ?1").bind(area).first();
  if (!c) return null;
  const g = await env.DB.prepare("SELECT * FROM ghosts WHERE card = ?1 AND area = ?2").bind(c.card, area).first();
  const r = await env.DB.prepare(
    "INSERT INTO crowns_removed (area, card, since, defences, decay, ghost, at, who, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) RETURNING id"
  )
    .bind(area, c.card, c.since, c.defences, c.decay || 0, g ? JSON.stringify(g) : null, now(), whoName(u), reason)
    .first();
  const o = g && (await env.RUNS.get(`runs/${c.card}/${area}`));
  if (o) await env.RUNS.put(`removed/${r.id}`, await o.arrayBuffer());
  await env.DB.prepare("DELETE FROM crowns WHERE area = ?1 AND card = ?2").bind(area, c.card).run();
  await log(env, u, `removed the crown of ${AREA_NAMES[area] || area} from ${c.card.slice(0, 12)} (kept as #${r.id}): ${reason}`);
  return r.id;
}
const AREA_NAMES = ["C1", "New Belt Line", "Wangan", "Yokohane", "Nagoya", "Osaka", "Hakone", "Fukuoka"];
function reasonOf(v) {
  const t = String(v ?? "").replace(/\s+/g, " ").trim().slice(0, 300);
  if (t.length < 3) fail(400, "give a reason");
  return t;
}

// a card as the page shows it
function cardRow(c) {
  return { id: c.id, name: nameText(c.name), maker: c.maker, car: c.car, created: c.created, seen: c.seen, flagged: c.flagged, banned: c.banned };
}

// a time attack row's key, checked
function taArgs(o) {
  const g = (k) => (o instanceof URLSearchParams ? o.get(k) : o[k]);
  const card = cardId(g("card"));
  const n = (k, hi) => {
    const v = Number(g(k));
    if (!Number.isInteger(v) || v < 0 || v > hi) fail(400, "bad " + k);
    return v;
  };
  return { card, course: n("course", COURSES - 1), maker: n("maker", 63), car: n("car", 63) };
}
const taInfo = (r) => {
  const i = JSON.parse(r.info);
  return { power: i.power, handling: i.handling, sections: i.sections || [], top_kmh: i.top_kmh || 0 };
};
async function withNames(env, rows) {
  const out = [];
  for (const r of rows) {
    const c = await env.DB.prepare("SELECT name FROM cards WHERE id = ?1").bind(r.card).first();
    out.push({ ...r, cname: c ? nameText(c.name) : "" });
  }
  return out;
}

export async function admin(req, env, url, p) {
  try {
    if (p === "/admin" && req.method === "GET") return file(PAGE, "text/html; charset=utf-8");
    if (p === "/admin/app.js" && req.method === "GET") return file(SCRIPT.replace("/*CARS*/[]", JSON.stringify(CARS)), "text/javascript; charset=utf-8");
    if (p === "/admin/app.css" && req.method === "GET") return file(STYLE, "text/css; charset=utf-8");
    if (!p.startsWith("/admin/api/")) fail(404, "no such page");
    const u = await who(req, env);
    const call = p.slice("/admin/api/".length);
    const get = req.method === "GET",
      post = req.method === "POST";

    if (get && call === "me") return json({ role: u.role, name: u.name });

    // the crowns, with their holders' runs
    if (get && call === "crowns") {
      await crownDecayColumn(env);
      const s = await settings(env),
        now = Math.floor(Date.now() / 1000);
      const { results } = await env.DB.prepare(
        "SELECT w.area, w.since, w.defences, w.decay, c.*, g.ms, g.run_len, g.at AS run_at, g.info FROM crowns w JOIN cards c ON c.id = w.card LEFT JOIN ghosts g ON g.card = w.card AND g.area = w.area ORDER BY w.area"
      ).all();
      return json({
        decay_days: s.crown_decay_days,
        crowns: results.map((r) => ({ area: r.area, since: r.since, defences: r.defences, decay: r.decay, hours: crownHours(r, s, now), ms: r.ms, run_len: r.run_len, run_at: r.run_at, card: cardRow(r), info: r.info ? JSON.parse(r.info) : null })),
      });
    }

    // the cards: by name (as text, folded) or id; flagged: the ones to look at
    if (get && call === "cards") {
      const q = (url.searchParams.get("q") || "").trim().slice(0, 64);
      const flagged = url.searchParams.get("flagged") === "1";
      let rows;
      if (flagged) rows = (await env.DB.prepare("SELECT * FROM cards WHERE flagged != 0 ORDER BY seen DESC LIMIT 200").all()).results;
      else if (/^[0-9a-f]{6,64}$/.test(q)) rows = (await env.DB.prepare("SELECT * FROM cards WHERE id LIKE ?1 ORDER BY seen DESC LIMIT 50").bind(q + "%").all()).results;
      else {
        const all = (await env.DB.prepare("SELECT * FROM cards ORDER BY seen DESC LIMIT 5000").all()).results;
        const f = fold(q);
        rows = all.filter((c) => !q || fold(nameText(c.name)).includes(f) || nameText(c.name).includes(q)).slice(0, 100);
      }
      return json({ cards: rows.map(cardRow) });
    }
    if (get && call === "card") {
      const id = cardId(url.searchParams.get("id"));
      const c = await env.DB.prepare("SELECT * FROM cards WHERE id = ?1").bind(id).first();
      if (!c) fail(404, "no such card");
      const { results } = await env.DB.prepare("SELECT * FROM ghosts WHERE card = ?1 ORDER BY area").bind(id).all();
      const crowns = (await env.DB.prepare("SELECT area FROM crowns WHERE card = ?1").bind(id).all()).results.map((r) => r.area);
      const races = await env.DB.prepare("SELECT COUNT(*) AS n, SUM(won) AS w FROM races WHERE card = ?1").bind(id).first();
      return json({ card: cardRow(c), ghosts: results.map(ghostRow), crowns, races: races.n, wins: races.w || 0 });
    }

    // a run to look at: the ghost (JSON), a 0 byte, its run (zlib), as the game's MT3DX_GHOST_REVIEW takes it
    if (get && call === "run") {
      const id = cardId(url.searchParams.get("card"));
      const area = Number(url.searchParams.get("area"));
      if (!Number.isInteger(area) || area < 0 || area >= AREAS) fail(400, "bad area");
      const g = await env.DB.prepare("SELECT * FROM ghosts WHERE card = ?1 AND area = ?2").bind(id, area).first();
      const o = g && (await env.RUNS.get(`runs/${id}/${area}`));
      if (!o) fail(404, "no run");
      const head = new TextEncoder().encode(JSON.stringify(ghostRow(g)));
      const z = new Uint8Array(await o.arrayBuffer());
      const out = new Uint8Array(head.length + 1 + z.length);
      out.set(head, 0), out.set(z, head.length + 1);
      await log(env, u, `downloaded the run of ${id.slice(0, 12)} in area ${area}`);
      return new Response(out, {
        headers: { "content-type": "application/octet-stream", "content-disposition": `attachment; filename="ghost-${id.slice(0, 12)}-${area}.s3dxghost"`, ...SECURITY },
      });
    }

    // time attack: a course's board (every card's best, flagged ones too; in one car when maker and car are given), or the flagged times of all courses
    if (get && call === "ta") {
      const rows = await taBoard(env, url, 100, true);
      return json({ rows: await withNames(env, rows) });
    }
    if (get && call === "ta-flagged") {
      const { results } = await env.DB.prepare("SELECT t.*, c.name AS cname FROM ta t JOIN cards c ON c.id = t.card WHERE t.flagged != 0 ORDER BY t.at DESC LIMIT 200").all();
      return json({ rows: results.map((r) => ({ card: r.card, cname: nameText(r.cname), course: r.course, maker: r.maker, car: r.car, ms: r.ms, when: r.at, flagged: r.flagged, run_len: r.run_len, ...taInfo(r) })) });
    }
    if (get && call === "ta-run") {
      const k = taArgs(url.searchParams);
      const r = await env.DB.prepare("SELECT * FROM ta WHERE card = ?1 AND course = ?2 AND maker = ?3 AND car = ?4").bind(k.card, k.course, k.maker, k.car).first();
      const o = r && (await env.RUNS.get(taKey(k.card, k.course, k.maker, k.car)));
      if (!o) fail(404, "no run");
      const head = new TextEncoder().encode(
        JSON.stringify({ card: r.card, course: r.course, ...JSON.parse(r.info), maker: r.maker, car: r.car, ms: r.ms, run_len: r.run_len, run_sum: r.run_sum, when: r.at })
      );
      const z = new Uint8Array(await o.arrayBuffer());
      const out = new Uint8Array(head.length + 1 + z.length);
      out.set(head, 0), out.set(z, head.length + 1);
      await log(env, u, `downloaded the time attack run of ${k.card.slice(0, 12)} on course ${k.course} (${k.maker}/${k.car})`);
      return new Response(out, {
        headers: { "content-type": "application/octet-stream", "content-disposition": `attachment; filename="ta-${k.card.slice(0, 12)}-${k.course}.s3dxghost"`, ...SECURITY },
      });
    }
    // a time looked at and found fine (a moderator may)
    if (post && call === "ta-ok") {
      const k = taArgs(await input(req));
      await env.DB.prepare("UPDATE ta SET flagged = 0 WHERE card = ?1 AND course = ?2 AND maker = ?3 AND car = ?4").bind(k.card, k.course, k.maker, k.car).run();
      await log(env, u, `passed the time of ${k.card.slice(0, 12)} on course ${k.course} (${k.maker}/${k.car})`);
      return json({ ok: true });
    }
    // a time reported to the owner: flagged again, as 2
    if (post && call === "ta-report") {
      const b = await input(req);
      const k = taArgs(b);
      await env.DB.prepare("UPDATE ta SET flagged = 2 WHERE card = ?1 AND course = ?2 AND maker = ?3 AND car = ?4").bind(k.card, k.course, k.maker, k.car).run();
      await log(env, u, `reported the time of ${k.card.slice(0, 12)} on course ${k.course}: ${String(b.why || "").slice(0, 200)}`);
      return json({ ok: true });
    }

    // the server browser's lobbies now (never their room codes: they carry the host's address)
    if (get && call === "lobbies") {
      const { results } = await env.DB.prepare(
        "SELECT l.card, l.name, l.players, l.max, l.locked, l.build, l.seen, c.name AS cname FROM lobbies l JOIN cards c ON c.id = l.card WHERE l.seen >= ?1 ORDER BY l.seen DESC"
      )
        .bind(now() - 90)
        .all();
      return json({ lobbies: results.map((r) => ({ card: r.card, cname: nameText(r.cname), name: r.name, players: r.players, max: r.max, locked: !!r.locked, build: r.build, seen: r.seen })) });
    }
    if (post && call === "lobby-close") {
      ownerOnly(u);
      const id = cardId((await input(req)).card);
      await env.DB.prepare("DELETE FROM lobbies WHERE card = ?1").bind(id).run();
      await log(env, u, `took the lobby of ${id.slice(0, 12)} off the list`);
      return json({ ok: true });
    }

    // a name looked at and found fine (it is not flagged again while it stays so)
    if (post && call === "name-ok") {
      const id = cardId((await input(req)).card);
      const r = await env.DB.prepare("UPDATE cards SET flagged = 0, name_ok = name WHERE id = ?1 AND flagged = 1").bind(id).run();
      await log(env, u, `passed the name of ${id.slice(0, 12)}`);
      return json({ ok: true, changed: r.meta.changes });
    }
    // a card reported to the owner (or the report dropped: the owner's)
    if (post && call === "report") {
      const b = await input(req);
      const id = cardId(b.card);
      const why = String(b.why || "").slice(0, 200);
      if (b.drop) {
        ownerOnly(u);
        await env.DB.prepare("UPDATE cards SET flagged = 0 WHERE id = ?1 AND flagged = 2").bind(id).run();
        await log(env, u, `dropped the report on ${id.slice(0, 12)}`);
      } else {
        await env.DB.prepare("UPDATE cards SET flagged = 2 WHERE id = ?1").bind(id).run();
        await log(env, u, `reported ${id.slice(0, 12)}: ${why}`);
      }
      return json({ ok: true });
    }

    // a crown taken away, with a reason (a moderator may): its ghost is kept for the owner to look at and give back
    if (post && call === "crown-remove") {
      const b = await input(req);
      const area = b.area;
      if (!Number.isInteger(area) || area < 0 || area >= AREAS) fail(400, "bad area");
      const id = await removeCrown(env, u, area, reasonOf(b.reason));
      if (!id) fail(404, "no crown there");
      return json({ ok: true, id });
    }
    // the crowns taken away, the latest first
    if (get && call === "removed-crowns") {
      const { results } = await env.DB.prepare(
        "SELECT r.*, c.name, c.maker, c.car, c.created, c.seen, c.flagged, c.banned FROM crowns_removed r LEFT JOIN cards c ON c.id = r.card ORDER BY r.id DESC LIMIT 100"
      ).all();
      return json({
        removed: results.map((r) => {
          const g = r.ghost ? JSON.parse(r.ghost) : null;
          return { id: r.id, area: r.area, since: r.since, defences: r.defences, at: r.at, who: r.who, reason: r.reason, restored: r.restored,
            card: cardRow({ ...r, id: r.card, name: r.name || "" }), ms: g ? g.ms : null, run_at: g ? g.at : null, info: g ? JSON.parse(g.info) : null };
        }),
      });
    }
    // a removed crown's run, as "run" gives a holder's
    if (get && call === "removed-run") {
      const id = Number(url.searchParams.get("id"));
      const r = Number.isInteger(id) && (await env.DB.prepare("SELECT * FROM crowns_removed WHERE id = ?1").bind(id).first());
      const o = r && r.ghost && (await env.RUNS.get(`removed/${id}`));
      if (!o) fail(404, "no run");
      const head = new TextEncoder().encode(JSON.stringify(ghostRow(JSON.parse(r.ghost))));
      const z = new Uint8Array(await o.arrayBuffer());
      const out = new Uint8Array(head.length + 1 + z.length);
      out.set(head, 0), out.set(z, head.length + 1);
      await log(env, u, `downloaded the run of removed crown #${id}`);
      return new Response(out, {
        headers: { "content-type": "application/octet-stream", "content-disposition": `attachment; filename="removed-${id}-${r.card.slice(0, 12)}-${r.area}.s3dxghost"`, ...SECURITY },
      });
    }

    // ---- the owner's ----
    // a removed crown given back: its holder, held since and defences as they were; a holder there now is removed in its turn (kept, so it can be
    // given back too). The holder's ghost in the area comes back if it has none now (a newer one stays: a holder's ghost is always its latest)
    if (post && call === "crown-restore") {
      ownerOnly(u);
      const id = (await input(req)).id;
      const r = Number.isInteger(id) && (await env.DB.prepare("SELECT * FROM crowns_removed WHERE id = ?1").bind(id).first());
      if (!r) fail(404, "no such removed crown");
      if (r.restored) fail(409, "already given back");
      const c = await env.DB.prepare("SELECT banned FROM cards WHERE id = ?1").bind(r.card).first();
      if (!c) fail(404, "the card is gone");
      if (c.banned) fail(409, "the card is banned: unban it first");
      await crownDecayColumn(env);
      const now_c = await env.DB.prepare("SELECT card FROM crowns WHERE area = ?1").bind(r.area).first();
      if (now_c && now_c.card !== r.card) await removeCrown(env, u, r.area, `replaced: removed crown #${id} given back to ${r.card.slice(0, 12)}`);
      const has = await env.DB.prepare("SELECT 1 FROM ghosts WHERE card = ?1 AND area = ?2").bind(r.card, r.area).first();
      if (!has) {
        const g = r.ghost && JSON.parse(r.ghost);
        const o = g && (await env.RUNS.get(`removed/${id}`));
        if (!o) fail(409, "its ghost is not kept: it cannot hold the crown");
        await env.RUNS.put(`runs/${r.card}/${r.area}`, await o.arrayBuffer());
        await env.DB.prepare("INSERT INTO ghosts (card, area, level, info, run_len, run_sum, zlen, ms, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)")
          .bind(r.card, r.area, g.level, g.info, g.run_len, g.run_sum, g.zlen, g.ms, g.at)
          .run();
      }
      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO crowns (area, card, since, defences, decay) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (area) DO UPDATE SET card = ?2, since = ?3, defences = ?4, decay = ?5"
        ).bind(r.area, r.card, r.since, r.defences, r.decay || 0),
        env.DB.prepare("UPDATE crowns_removed SET restored = ?2 WHERE id = ?1").bind(id, now()),
      ]);
      await log(env, u, `gave back the crown of ${AREA_NAMES[r.area] || r.area} to ${r.card.slice(0, 12)} (removed crown #${id})`);
      return json({ ok: true });
    }
    // hours added to (or taken from) a crown's count: its ghost weakens as if held that much longer
    if (post && call === "crown-decay") {
      ownerOnly(u);
      const b = await input(req);
      if (!Number.isInteger(b.area) || b.area < 0 || b.area >= AREAS) fail(400, "bad area");
      if (!Number.isInteger(b.add) || b.add < -100000 || b.add > 100000) fail(400, "bad hours");
      await crownDecayColumn(env);
      const r = await env.DB.prepare("UPDATE crowns SET decay = MAX(0, MIN(100000, decay + ?2)) WHERE area = ?1").bind(b.area, b.add).run();
      if (!r.meta?.changes) fail(404, "no crown there");
      await log(env, u, `${b.add >= 0 ? "added" : "took"} ${Math.abs(b.add)} hours ${b.add >= 0 ? "to" : "from"} the crown of area ${b.area}`);
      return json({ ok: true });
    }
    if (post && call === "crown-decay-days") {
      ownerOnly(u);
      const d = (await input(req)).days;
      if (d !== "off" && (!Number.isInteger(d) || d < 0 || d > 3650)) fail(400, "bad days (0 to 3650, or off)");
      await setSetting(env, "crown_decay_days", String(d));
      gateForget();
      await log(env, u, `crowns weaken on their own ${d === "off" ? "never" : "after " + d + " days"}`);
      return json({ ok: true });
    }
    if (post && call === "ta-remove") {
      ownerOnly(u);
      const k = taArgs(await input(req));
      const r = await env.DB.prepare("SELECT ms FROM ta WHERE card = ?1 AND course = ?2 AND maker = ?3 AND car = ?4").bind(k.card, k.course, k.maker, k.car).first();
      await env.RUNS.delete(taKey(k.card, k.course, k.maker, k.car));
      await env.DB.prepare("DELETE FROM ta WHERE card = ?1 AND course = ?2 AND maker = ?3 AND car = ?4").bind(k.card, k.course, k.maker, k.car).run();
      await log(env, u, `removed the time of ${k.card.slice(0, 12)} on course ${k.course} (${k.maker}/${k.car})${r ? ", " + (r.ms / 1000).toFixed(3) + " s" : ""}`);
      return json({ ok: true });
    }
    if (post && call === "delete-runs") {
      ownerOnly(u);
      const id = cardId((await input(req)).card);
      for (const w of (await env.DB.prepare("SELECT area FROM crowns WHERE card = ?1").bind(id).all()).results) await removeCrown(env, u, w.area, "its runs deleted");
      const { results } = await env.DB.prepare("SELECT area FROM ghosts WHERE card = ?1").bind(id).all();
      for (const r of results) await env.RUNS.delete(`runs/${id}/${r.area}`);
      const ta = (await env.DB.prepare("SELECT course, maker, car FROM ta WHERE card = ?1").bind(id).all()).results;
      for (const r of ta) await env.RUNS.delete(taKey(id, r.course, r.maker, r.car));
      await env.DB.batch([
        env.DB.prepare("DELETE FROM ghosts WHERE card = ?1").bind(id),
        env.DB.prepare("DELETE FROM crowns WHERE card = ?1").bind(id),
        env.DB.prepare("DELETE FROM challenges WHERE card = ?1 OR rival = ?1").bind(id),
        env.DB.prepare("DELETE FROM ta WHERE card = ?1").bind(id),
      ]);
      await log(env, u, `deleted the runs of ${id.slice(0, 12)} (${results.length} ghosts, ${ta.length} time attack), its crowns and challenges`);
      return json({ ok: true, runs: results.length, ta: ta.length });
    }
    if (post && call === "ban") {
      ownerOnly(u);
      const b = await input(req);
      const id = cardId(b.card);
      await env.DB.prepare("UPDATE cards SET banned = ?2 WHERE id = ?1").bind(id, b.ban ? 1 : 0).run();
      if (b.ban) for (const w of (await env.DB.prepare("SELECT area FROM crowns WHERE card = ?1").bind(id).all()).results) await removeCrown(env, u, w.area, "card banned"); // (a banned card's crowns go back to their first holders)
      await log(env, u, `${b.ban ? "banned" : "unbanned"} ${id.slice(0, 12)}`);
      return json({ ok: true });
    }
    if (get && call === "mods") {
      ownerOnly(u);
      return json({ mods: (await env.DB.prepare("SELECT id, name, created FROM mods ORDER BY id").all()).results });
    }
    if (post && call === "mod-add") {
      ownerOnly(u);
      const name = String((await input(req)).name || "")
        .replace(/[^\w .-]/g, "")
        .trim()
        .slice(0, 32);
      if (!name) fail(400, "a name, please");
      const key = [...crypto.getRandomValues(new Uint8Array(24))].map((b) => b.toString(16).padStart(2, "0")).join("");
      await env.DB.prepare("INSERT INTO mods (name, key_hash, created) VALUES (?1, ?2, ?3)").bind(name, await sha256hex(key), now()).run();
      await log(env, u, `made moderator ${name}`);
      return json({ ok: true, key }); // (shown this once)
    }
    if (post && call === "mod-remove") {
      ownerOnly(u);
      const id = (await input(req)).id;
      if (!Number.isInteger(id)) fail(400, "bad id");
      const m = await env.DB.prepare("SELECT name FROM mods WHERE id = ?1").bind(id).first();
      await env.DB.prepare("DELETE FROM mods WHERE id = ?1").bind(id).run();
      await log(env, u, `removed moderator ${m ? m.name : id}`);
      return json({ ok: true });
    }
    // the relay and punching: their switches, limits, use and warnings (src/relay.js)
    if (get && call === "relay") {
      ownerOnly(u);
      return json(await relayStatus(env));
    }
    if (post && call === "relay") {
      ownerOnly(u);
      await relaySet(env, await input(req), (what) => log(env, u, what));
      gateForget();
      return json(await relayStatus(env));
    }
    if (post && call === "relay-test-alert") {
      ownerOnly(u);
      const sent = await alert(env, "Test message.");
      await log(env, u, "sent a test warning");
      return json({ ok: true, sent });
    }
    if (get && call === "log") {
      ownerOnly(u);
      return json({ log: (await env.DB.prepare("SELECT at, who, what FROM audit ORDER BY id DESC LIMIT 300").all()).results });
    }
    fail(404, "no such call");
  } catch (e) {
    if (e instanceof Answer) {
      e.res.headers.set("cache-control", "no-store");
      return e.res;
    }
    throw e;
  }
}
