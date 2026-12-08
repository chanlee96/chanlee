import crypto from "node:crypto";
import type { Config, Context } from "@netlify/functions";
import { getDatabase } from "@netlify/database";

const db = getDatabase();

type AuthPayload =
  | { role: "admin" }
  | { role: "booth"; booth_id: number };

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}

function errorResponse(message: string, status = 400): Response {
  return jsonResponse({ error: message }, status);
}

function formatKst(value: Date | string | null | undefined): string {
  if (!value) return "";
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return new Intl.DateTimeFormat("sv-SE", {
    timeZone: "Asia/Seoul",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  })
    .format(d)
    .replace("T", " ");
}

async function getAuthSecret(): Promise<string> {
  const envSecret = typeof Netlify !== "undefined" ? Netlify.env.get("AUTH_SECRET") : undefined;
  if (envSecret && envSecret.trim()) return envSecret.trim();

  const existing = await db.sql<{ value: string }>`
    SELECT value FROM settings WHERE key = 'auth_secret'
  `;
  if (existing.length > 0 && existing[0].value) {
    return existing[0].value;
  }

  const generated = crypto.randomBytes(32).toString("hex");
  await db.sql`
    INSERT INTO settings (key, value)
    VALUES ('auth_secret', ${generated})
    ON CONFLICT (key) DO NOTHING
  `;
  const reread = await db.sql<{ value: string }>`
    SELECT value FROM settings WHERE key = 'auth_secret'
  `;
  return reread[0]?.value ?? generated;
}

function makeToken(secret: string, payload: AuthPayload): string {
  const raw = Buffer.from(JSON.stringify(payload), "utf8");
  const b64 = raw.toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(b64).digest("hex");
  return `${b64}.${sig}`;
}

function verifyToken(secret: string, token: string | null): AuthPayload | null {
  if (!token || !token.includes(".")) return null;
  const idx = token.indexOf(".");
  const b64 = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  const expected = crypto.createHmac("sha256", secret).update(b64).digest("hex");
  const sigBuf = Buffer.from(sig, "utf8");
  const expBuf = Buffer.from(expected, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    return JSON.parse(Buffer.from(b64, "base64url").toString("utf8")) as AuthPayload;
  } catch {
    return null;
  }
}

async function getAuth(req: Request, url: URL): Promise<AuthPayload | null> {
  const authHeader = req.headers.get("authorization") || "";
  let token: string | null = null;
  if (authHeader.startsWith("Bearer ")) {
    token = authHeader.slice(7).trim();
  } else if (req.headers.get("x-auth-token")) {
    token = (req.headers.get("x-auth-token") || "").trim();
  } else if (url.searchParams.get("token")) {
    token = url.searchParams.get("token");
  }
  if (!token) return null;
  const secret = await getAuthSecret();
  return verifyToken(secret, token);
}

async function logAudit(
  client: any,
  actorType: string,
  actorId: number | null,
  actorName: string,
  action: string,
  targetType: string,
  targetId: number | null,
  summary: string,
  details?: Record<string, unknown>
): Promise<void> {
  await client.query(
    `INSERT INTO audit_logs
      (actor_type, actor_id, actor_name, action, target_type, target_id, summary, details)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [
      actorType,
      actorId,
      actorName,
      action,
      targetType,
      targetId,
      summary,
      details ? JSON.stringify(details) : null,
    ]
  );
}

async function computeFullSnapshot(includeSecrets = false) {
  const [settingsRows, teamsRows, boothsRows, finalRows, matchesRows, missionsRows] =
    await Promise.all([
      db.sql<{ key: string; value: string }>`SELECT key, value FROM settings`,
      db.sql<{ id: number; name: string; color: string }>`SELECT id, name, color FROM teams ORDER BY id ASC`,
      db.sql<{ id: number; name: string; location: string; pin: string }>`
        SELECT id, name, location, pin FROM booths ORDER BY id ASC
      `,
      db.sql<{ team_id: number; rank: number | null; points: number; updated_at: Date }>`
        SELECT team_id, rank, points, updated_at FROM final_scores ORDER BY team_id ASC
      `,
      db.sql<{
        id: number;
        booth_id: number;
        team_a_id: number;
        team_b_id: number;
        winner_team_id: number | null;
        points: number;
        created_at: Date;
      }>`
        SELECT id, booth_id, team_a_id, team_b_id, winner_team_id, points, created_at
        FROM match_records
        WHERE is_deleted = FALSE
        ORDER BY id DESC
      `,
      db.sql<{
        id: number;
        booth_id: number;
        team_id: number;
        delta: number;
        created_at: Date;
      }>`
        SELECT id, booth_id, team_id, delta, created_at
        FROM mission_records
        WHERE is_deleted = FALSE
        ORDER BY id DESC
      `,
    ]);

  const settingsRaw: Record<string, string> = {};
  for (const r of settingsRows) settingsRaw[r.key] = r.value;

  const teams = teamsRows.map((t) => ({ id: Number(t.id), name: t.name, color: t.color }));
  const booths = boothsRows.map((b) =>
    includeSecrets
      ? { id: Number(b.id), name: b.name, location: b.location, pin: b.pin }
      : { id: Number(b.id), name: b.name, location: b.location }
  );

  const finalMap: Record<
    number,
    { team_id: number; rank: number | null; points: number; updated_at: string }
  > = {};
  for (const r of finalRows) {
    finalMap[Number(r.team_id)] = {
      team_id: Number(r.team_id),
      rank: r.rank === null ? null : Number(r.rank),
      points: Number(r.points || 0),
      updated_at: formatKst(r.updated_at),
    };
  }

  const teamStats: Record<number, any> = {};
  const matrix: Record<string, Record<string, { match_points: number; match_wins: number; mission_points: number; subtotal: number }>> = {};

  for (const t of teams) {
    teamStats[t.id] = {
      team_id: t.id,
      name: t.name,
      color: t.color,
      match_wins: 0,
      match_draws: 0,
      match_losses: 0,
      match_points: 0,
      mission_points: 0,
      prelim_points: 0,
      final_rank: finalMap[t.id]?.rank ?? null,
      final_points: finalMap[t.id]?.points ?? 0,
      total_points: 0,
    };
    matrix[String(t.id)] = {};
    for (const b of booths) {
      matrix[String(t.id)][String(b.id)] = {
        match_points: 0,
        match_wins: 0,
        mission_points: 0,
        subtotal: 0,
      };
    }
  }

  const boothStats: Record<number, any> = {};
  for (const b of booths) {
    boothStats[b.id] = {
      booth_id: b.id,
      name: b.name,
      location: b.location,
      match_count: 0,
      mission_ops_count: 0,
      mission_total_points: 0,
      total_entries: 0,
    };
  }

  for (const m of matchesRows) {
    const bid = Number(m.booth_id);
    const ta = Number(m.team_a_id);
    const tb = Number(m.team_b_id);
    const winner = m.winner_team_id === null ? null : Number(m.winner_team_id);
    const pts = Number(m.points ?? 1);

    if (boothStats[bid]) {
      boothStats[bid].match_count += 1;
      boothStats[bid].total_entries += 1;
    }

    if (winner === null) {
      if (teamStats[ta]) teamStats[ta].match_draws += 1;
      if (teamStats[tb]) teamStats[tb].match_draws += 1;
    } else {
      const loser = winner === ta ? tb : ta;
      if (teamStats[winner]) {
        teamStats[winner].match_wins += 1;
        teamStats[winner].match_points += pts;
        const cell = matrix[String(winner)]?.[String(bid)];
        if (cell) {
          cell.match_wins += 1;
          cell.match_points += pts;
        }
      }
      if (teamStats[loser]) teamStats[loser].match_losses += 1;
    }
  }

  for (const ms of missionsRows) {
    const bid = Number(ms.booth_id);
    const tid = Number(ms.team_id);
    const delta = Number(ms.delta);
    if (boothStats[bid]) {
      boothStats[bid].mission_ops_count += 1;
      boothStats[bid].mission_total_points += delta;
      boothStats[bid].total_entries += 1;
    }
    if (teamStats[tid]) {
      teamStats[tid].mission_points += delta;
      const cell = matrix[String(tid)]?.[String(bid)];
      if (cell) cell.mission_points += delta;
    }
  }

  for (const t of teams) {
    const st = teamStats[t.id];
    st.prelim_points = st.match_points + st.mission_points;
    st.total_points = st.prelim_points + st.final_points;
    for (const b of booths) {
      const cell = matrix[String(t.id)][String(b.id)];
      cell.subtotal = cell.match_points + cell.mission_points;
    }
  }

  const standings = Object.values(teamStats).sort(
    (a, b) =>
      b.total_points - a.total_points ||
      b.final_points - a.final_points ||
      b.match_wins - a.match_wins ||
      a.team_id - b.team_id
  );

  let prevPts: number | null = null;
  let currentRank = 0;
  standings.forEach((st, idx) => {
    if (prevPts === null || st.total_points !== prevPts) {
      currentRank = idx + 1;
      prevPts = st.total_points;
    }
    st.rank = currentRank;
  });

  const winners = standings.filter((st) => st.rank === 1);

  const presetParts = (settingsRaw.final_points_preset || "5,4,3,2,1,0")
    .split(",")
    .map((x) => Number(x.trim()))
    .filter((x) => !Number.isNaN(x));
  while (presetParts.length < 6) presetParts.push(0);

  const settingsOut: Record<string, unknown> = {
    event_title: settingsRaw.event_title || "6개 조 · 8개 부스 실시간 점수 집계",
    prelim_locked: settingsRaw.prelim_locked === "1",
    blind_mode: settingsRaw.blind_mode === "1",
    winner_announced: settingsRaw.winner_announced === "1",
    final_points_preset: presetParts.slice(0, 6),
  };
  if (includeSecrets) {
    settingsOut.admin_pin = settingsRaw.admin_pin || "0000";
  }

  return {
    settings: settingsOut,
    teams,
    booths,
    standings,
    winners,
    booth_stats: booths.map((b) => boothStats[b.id]),
    matrix,
    final_scores: teams.map((t) => finalMap[t.id] ?? { team_id: t.id, rank: null, points: 0, updated_at: "" }),
    server_time: formatKst(new Date()),
  };
}

async function getPublicState(isAdmin: boolean) {
  const snap = await computeFullSnapshot(false);
  if (snap.settings.blind_mode && !isAdmin) {
    snap.standings = snap.teams.map((t) => ({
      team_id: t.id,
      name: t.name,
      color: t.color,
      rank: null,
      match_wins: null,
      match_draws: null,
      match_losses: null,
      match_points: null,
      mission_points: null,
      prelim_points: null,
      final_rank: null,
      final_points: null,
      total_points: null,
    }));
    snap.winners = [];
    snap.matrix = {};
    snap.final_scores = [];
  }
  return snap;
}

async function getBoothState(boothId: number) {
  const [settingsRows, boothRows, teamsRows, missionSums, recentMatches, recentMissions] =
    await Promise.all([
      db.sql<{ key: string; value: string }>`SELECT key, value FROM settings`,
      db.sql<{ id: number; name: string; location: string }>`
        SELECT id, name, location FROM booths WHERE id = ${boothId}
      `,
      db.sql<{ id: number; name: string; color: string }>`SELECT id, name, color FROM teams ORDER BY id ASC`,
      db.sql<{ team_id: number; total: string }>`
        SELECT team_id, COALESCE(SUM(delta), 0)::text AS total
        FROM mission_records
        WHERE booth_id = ${boothId} AND is_deleted = FALSE
        GROUP BY team_id
      `,
      db.sql<{
        id: number;
        team_a_id: number;
        team_b_id: number;
        winner_team_id: number | null;
        points: number;
        created_at: Date;
      }>`
        SELECT id, team_a_id, team_b_id, winner_team_id, points, created_at
        FROM match_records
        WHERE booth_id = ${boothId} AND is_deleted = FALSE
        ORDER BY id DESC
        LIMIT 40
      `,
      db.sql<{ id: number; team_id: number; delta: number; created_at: Date }>`
        SELECT id, team_id, delta, created_at
        FROM mission_records
        WHERE booth_id = ${boothId} AND is_deleted = FALSE
        ORDER BY id DESC
        LIMIT 40
      `,
    ]);

  if (boothRows.length === 0) {
    throw new Error("존재하지 않는 부스입니다.");
  }

  const settingsRaw: Record<string, string> = {};
  for (const r of settingsRows) settingsRaw[r.key] = r.value;

  const teams = teamsRows.map((t) => ({ id: Number(t.id), name: t.name, color: t.color }));
  const teamMap = Object.fromEntries(teams.map((t) => [t.id, t]));

  const missionCounts: Record<string, number> = {};
  for (const t of teams) missionCounts[String(t.id)] = 0;
  for (const r of missionSums) missionCounts[String(r.team_id)] = Number(r.total || 0);

  const records: Array<Record<string, unknown>> = [];
  for (const m of recentMatches) {
    const ta = teamMap[Number(m.team_a_id)]?.name ?? `${m.team_a_id}조`;
    const tb = teamMap[Number(m.team_b_id)]?.name ?? `${m.team_b_id}조`;
    const summary =
      m.winner_team_id === null
        ? `${ta} vs ${tb} · 무승부 (0점)`
        : `${ta} vs ${tb} · ${teamMap[Number(m.winner_team_id)]?.name ?? `${m.winner_team_id}조`} 승 (+${m.points}점)`;
    records.push({
      record_type: "match",
      id: Number(m.id),
      team_a_id: Number(m.team_a_id),
      team_b_id: Number(m.team_b_id),
      winner_team_id: m.winner_team_id === null ? null : Number(m.winner_team_id),
      summary,
      created_at: formatKst(m.created_at),
      _ts: new Date(m.created_at).getTime(),
    });
  }
  for (const ms of recentMissions) {
    const tname = teamMap[Number(ms.team_id)]?.name ?? `${ms.team_id}조`;
    const sign = Number(ms.delta) > 0 ? "+1" : "-1";
    records.push({
      record_type: "mission",
      id: Number(ms.id),
      team_id: Number(ms.team_id),
      delta: Number(ms.delta),
      summary: `${tname} 미션 ${sign}점`,
      created_at: formatKst(ms.created_at),
      _ts: new Date(ms.created_at).getTime(),
    });
  }

  records.sort((a, b) => Number(b._ts) - Number(a._ts) || Number(b.id) - Number(a.id));

  return {
    booth: {
      id: Number(boothRows[0].id),
      name: boothRows[0].name,
      location: boothRows[0].location,
    },
    event_title: settingsRaw.event_title || "6개 조 · 8개 부스 실시간 점수 집계",
    prelim_locked: settingsRaw.prelim_locked === "1",
    blind_mode: settingsRaw.blind_mode === "1",
    teams,
    mission_counts: missionCounts,
    recent_records: records.slice(0, 50).map(({ _ts, ...rest }) => rest),
  };
}

async function getAdminDashboard() {
  const [snap, matches, missions, auditRows] = await Promise.all([
    computeFullSnapshot(true),
    db.sql<{
      id: number;
      booth_id: number;
      team_a_id: number;
      team_b_id: number;
      winner_team_id: number | null;
      points: number;
      created_at: Date;
    }>`
      SELECT id, booth_id, team_a_id, team_b_id, winner_team_id, points, created_at
      FROM match_records
      WHERE is_deleted = FALSE
      ORDER BY id DESC
      LIMIT 100
    `,
    db.sql<{ id: number; booth_id: number; team_id: number; delta: number; created_at: Date }>`
      SELECT id, booth_id, team_id, delta, created_at
      FROM mission_records
      WHERE is_deleted = FALSE
      ORDER BY id DESC
      LIMIT 100
    `,
    db.sql<{
      id: number;
      actor_type: string;
      actor_id: number | null;
      actor_name: string;
      action: string;
      target_type: string;
      target_id: number | null;
      summary: string;
      created_at: Date;
    }>`
      SELECT id, actor_type, actor_id, actor_name, action, target_type, target_id, summary, created_at
      FROM audit_logs
      ORDER BY id DESC
      LIMIT 150
    `,
  ]);

  const teamMap = Object.fromEntries(snap.teams.map((t) => [t.id, t.name]));
  const boothMap = Object.fromEntries(snap.booths.map((b) => [b.id, b.name]));

  const allRecords: Array<Record<string, unknown>> = [];
  for (const m of matches) {
    const bname = boothMap[Number(m.booth_id)] ?? `${m.booth_id}번 부스`;
    const ta = teamMap[Number(m.team_a_id)] ?? `${m.team_a_id}조`;
    const tb = teamMap[Number(m.team_b_id)] ?? `${m.team_b_id}조`;
    const summary =
      m.winner_team_id === null
        ? `[${bname}] ${ta} vs ${tb} · 무승부 (0점)`
        : `[${bname}] ${ta} vs ${tb} · ${teamMap[Number(m.winner_team_id)] ?? `${m.winner_team_id}조`} 승 (+${m.points}점)`;
    allRecords.push({
      record_type: "match",
      id: Number(m.id),
      booth_id: Number(m.booth_id),
      booth_name: bname,
      summary,
      created_at: formatKst(m.created_at),
      _ts: new Date(m.created_at).getTime(),
    });
  }
  for (const ms of missions) {
    const bname = boothMap[Number(ms.booth_id)] ?? `${ms.booth_id}번 부스`;
    const tname = teamMap[Number(ms.team_id)] ?? `${ms.team_id}조`;
    const sign = Number(ms.delta) > 0 ? "+1" : "-1";
    allRecords.push({
      record_type: "mission",
      id: Number(ms.id),
      booth_id: Number(ms.booth_id),
      booth_name: bname,
      summary: `[${bname}] ${tname} 미션 ${sign}점`,
      created_at: formatKst(ms.created_at),
      _ts: new Date(ms.created_at).getTime(),
    });
  }
  allRecords.sort((a, b) => Number(b._ts) - Number(a._ts) || Number(b.id) - Number(a.id));

  return {
    ...snap,
    records: allRecords.slice(0, 120).map(({ _ts, ...rest }) => rest),
    audit_logs: auditRows.map((a) => ({
      ...a,
      id: Number(a.id),
      created_at: formatKst(a.created_at),
    })),
  };
}

function csvEscape(val: unknown): string {
  const s = String(val ?? "");
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

async function buildCsvText(): Promise<string> {
  const snap = await computeFullSnapshot(false);
  const rows: unknown[][] = [];

  rows.push([snap.settings.event_title, "집계 시각", snap.server_time]);
  rows.push([]);
  rows.push(["[1. 최종 순위표]"]);
  rows.push([
    "순위",
    "조",
    "대결 승",
    "대결 무",
    "대결 패",
    "대결 점수",
    "부스 미션 점수",
    "예선 소계",
    "최종 게임 순위",
    "최종 게임 점수",
    "총점",
  ]);
  for (const st of snap.standings) {
    rows.push([
      st.rank,
      st.name,
      st.match_wins,
      st.match_draws,
      st.match_losses,
      st.match_points,
      st.mission_points,
      st.prelim_points,
      st.final_rank !== null ? st.final_rank : "-",
      st.final_points,
      st.total_points,
    ]);
  }
  rows.push([]);
  rows.push(["[2. 6개 조 x 8개 부스 상세 집계 매트릭스 (대결점수/미션점수/합계)]"]);
  rows.push(["조", ...snap.booths.map((b) => `${b.name}(${b.location})`), "예선 합계"]);
  for (const t of snap.teams) {
    let prelimSum = 0;
    const cells = snap.booths.map((b) => {
      const c = snap.matrix[String(t.id)][String(b.id)];
      prelimSum += c.subtotal;
      return `대결 ${c.match_points} / 미션 ${c.mission_points} (합 ${c.subtotal})`;
    });
    rows.push([t.name, ...cells, prelimSum]);
  }

  return "\ufeff" + rows.map((r) => r.map(csvEscape).join(",")).join("\r\n");
}

async function readJsonBody(req: Request): Promise<Record<string, any>> {
  const text = await req.text();
  if (!text) return {};
  return JSON.parse(text);
}

export default async (req: Request, _context: Context): Promise<Response> => {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method.toUpperCase();

  try {
    // Health & Polling hint for Netlify serverless
    if (method === "GET" && path === "/api/health") {
      return jsonResponse({ ok: true, platform: "netlify" });
    }
    if (method === "GET" && path === "/api/events") {
      return jsonResponse({ mode: "polling", intervalMs: 2000 });
    }

    // Public state
    if (method === "GET" && path === "/api/state") {
      const auth = await getAuth(req, url);
      return jsonResponse(await getPublicState(auth?.role === "admin"));
    }

    // Auth: Booth
    if (method === "POST" && path === "/api/auth/booth") {
      const body = await readJsonBody(req);
      const boothId = Number(body.booth_id || 0);
      const pin = String(body.pin ?? "").trim();
      const rows = await db.sql<{ id: number; name: string; location: string; pin: string }>`
        SELECT id, name, location, pin FROM booths WHERE id = ${boothId}
      `;
      if (rows.length === 0 || String(rows[0].pin).trim() !== pin) {
        return errorResponse("부스 번호 또는 PIN이 올바르지 않습니다.", 401);
      }
      const secret = await getAuthSecret();
      const booth = { id: Number(rows[0].id), name: rows[0].name, location: rows[0].location };
      const token = makeToken(secret, { role: "booth", booth_id: booth.id });
      return jsonResponse({ token, booth });
    }

    // Auth: Admin
    if (method === "POST" && path === "/api/auth/admin") {
      const body = await readJsonBody(req);
      const pin = String(body.pin ?? "").trim();
      const rows = await db.sql<{ value: string }>`
        SELECT value FROM settings WHERE key = 'admin_pin'
      `;
      if (rows.length === 0 || String(rows[0].value).trim() !== pin) {
        return errorResponse("관리자 PIN이 올바르지 않습니다.", 401);
      }
      const secret = await getAuthSecret();
      const token = makeToken(secret, { role: "admin" });
      return jsonResponse({ token });
    }

    // Booth routes
    if (path.startsWith("/api/booth/")) {
      const auth = await getAuth(req, url);
      if (!auth || auth.role !== "booth") {
        return errorResponse("부스 인증이 필요합니다. PIN으로 다시 로그인해 주세요.", 401);
      }
      const boothId = auth.booth_id;

      if (method === "GET" && path === "/api/booth/me") {
        return jsonResponse(await getBoothState(boothId));
      }

      if (method === "POST" && path === "/api/booth/match") {
        const body = await readJsonBody(req);
        const teamA = Number(body.team_a_id || 0);
        const teamB = Number(body.team_b_id || 0);
        const result = String(body.result || "").toUpperCase();

        if (teamA === teamB) return errorResponse("서로 다른 두 조를 선택해야 합니다.", 400);
        if (!["A", "B", "DRAW"].includes(result)) {
          return errorResponse("판정 결과는 A, B, DRAW 중 하나여야 합니다.", 400);
        }

        const client = await db.pool.connect();
        try {
          await client.query("BEGIN");
          const lockRow = await client.query(
            "SELECT value FROM settings WHERE key = 'prelim_locked'"
          );
          if (lockRow.rows[0]?.value === "1") {
            await client.query("ROLLBACK");
            return errorResponse("예선이 마감되어 점수를 입력할 수 없습니다.", 403);
          }

          const boothRes = await client.query("SELECT id, name FROM booths WHERE id = $1", [boothId]);
          const teamsRes = await client.query(
            "SELECT id, name FROM teams WHERE id = ANY($1::int[])",
            [[teamA, teamB]]
          );
          if (boothRes.rows.length === 0 || teamsRes.rows.length < 2) {
            await client.query("ROLLBACK");
            return errorResponse("유효하지 않은 부스 또는 조입니다.", 400);
          }

          const nameMap = Object.fromEntries(teamsRes.rows.map((r: any) => [Number(r.id), r.name]));
          const winnerId = result === "A" ? teamA : result === "B" ? teamB : null;
          const pts = winnerId === null ? 0 : 1;
          const summary =
            winnerId === null
              ? `${nameMap[teamA]} vs ${nameMap[teamB]} → 무승부 (0점)`
              : `${nameMap[teamA]} vs ${nameMap[teamB]} → ${nameMap[winnerId]} 승 (+1점)`;

          const ins = await client.query(
            `INSERT INTO match_records (booth_id, team_a_id, team_b_id, winner_team_id, points)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, created_at`,
            [boothId, teamA, teamB, winnerId, pts]
          );
          const recId = Number(ins.rows[0].id);

          await logAudit(
            client,
            "booth",
            boothId,
            boothRes.rows[0].name,
            "CREATE_MATCH",
            "match",
            recId,
            summary,
            { booth_id: boothId, team_a_id: teamA, team_b_id: teamB, winner_team_id: winnerId, points: pts }
          );
          await client.query("COMMIT");

          return jsonResponse(
            {
              record: { id: recId, summary, created_at: formatKst(ins.rows[0].created_at) },
              booth_state: await getBoothState(boothId),
            },
            201
          );
        } catch (err) {
          await client.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          client.release();
        }
      }

      if (method === "POST" && path === "/api/booth/mission") {
        const body = await readJsonBody(req);
        const teamId = Number(body.team_id || 0);
        const delta = Number(body.delta || 0);
        if (delta !== 1 && delta !== -1) {
          return errorResponse("미션 증감값은 +1 또는 -1이어야 합니다.", 400);
        }

        const client = await db.pool.connect();
        try {
          await client.query("BEGIN");
          // Advisory lock per (booth_id, team_id) prevents race conditions on 0-floor check
          await client.query("SELECT pg_advisory_xact_lock($1, $2)", [boothId, teamId]);

          const lockRow = await client.query(
            "SELECT value FROM settings WHERE key = 'prelim_locked'"
          );
          if (lockRow.rows[0]?.value === "1") {
            await client.query("ROLLBACK");
            return errorResponse("예선이 마감되어 점수를 입력할 수 없습니다.", 403);
          }

          const boothRes = await client.query("SELECT id, name FROM booths WHERE id = $1", [boothId]);
          const teamRes = await client.query("SELECT id, name FROM teams WHERE id = $1", [teamId]);
          if (boothRes.rows.length === 0 || teamRes.rows.length === 0) {
            await client.query("ROLLBACK");
            return errorResponse("유효하지 않은 부스 또는 조입니다.", 400);
          }

          const sumRes = await client.query(
            `SELECT COALESCE(SUM(delta), 0)::int AS total
             FROM mission_records
             WHERE booth_id = $1 AND team_id = $2 AND is_deleted = FALSE`,
            [boothId, teamId]
          );
          const current = Number(sumRes.rows[0].total || 0);
          const newTotal = current + delta;
          if (newTotal < 0) {
            await client.query("ROLLBACK");
            return errorResponse("미션 점수는 0 미만으로 내려갈 수 없습니다.", 400);
          }

          const ins = await client.query(
            `INSERT INTO mission_records (booth_id, team_id, delta)
             VALUES ($1, $2, $3)
             RETURNING id, created_at`,
            [boothId, teamId, delta]
          );
          const recId = Number(ins.rows[0].id);
          const sign = delta > 0 ? "+1" : "-1";
          const summary = `${teamRes.rows[0].name} 미션 ${sign}점 (부스 누적 ${newTotal}점)`;

          await logAudit(
            client,
            "booth",
            boothId,
            boothRes.rows[0].name,
            "CREATE_MISSION",
            "mission",
            recId,
            summary,
            { booth_id: boothId, team_id: teamId, delta, new_total: newTotal }
          );
          await client.query("COMMIT");

          return jsonResponse(
            {
              record: {
                id: recId,
                team_id: teamId,
                new_total: newTotal,
                summary,
                created_at: formatKst(ins.rows[0].created_at),
              },
              booth_state: await getBoothState(boothId),
            },
            201
          );
        } catch (err) {
          await client.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          client.release();
        }
      }

      if (method === "POST" && path === "/api/booth/undo") {
        const body = await readJsonBody(req);
        const recordType = String(body.record_type || "");
        const recordId = Number(body.record_id || 0);
        const delResult = await deleteRecordTx(recordType, recordId, "booth", boothId, boothId);
        if (!delResult.ok) return errorResponse(delResult.error!, delResult.status!);
        return jsonResponse({
          result: delResult.data,
          booth_state: await getBoothState(boothId),
        });
      }

      return errorResponse("존재하지 않는 API 경로입니다.", 404);
    }

    // Admin routes
    if (path.startsWith("/api/admin/")) {
      const auth = await getAuth(req, url);
      if (!auth || auth.role !== "admin") {
        return errorResponse("관리자 인증이 필요합니다.", 401);
      }

      if (method === "GET" && path === "/api/admin/dashboard") {
        return jsonResponse(await getAdminDashboard());
      }

      if (method === "GET" && path === "/api/admin/export.csv") {
        const csvText = await buildCsvText();
        return new Response(csvText, {
          status: 200,
          headers: {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": 'attachment; filename="event_scores.csv"',
            "Cache-Control": "no-store",
          },
        });
      }

      if (method === "POST" && path === "/api/admin/controls") {
        const body = await readJsonBody(req);
        const client = await db.pool.connect();
        try {
          await client.query("BEGIN");
          const changes: string[] = [];

          if (typeof body.prelim_locked === "boolean") {
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('prelim_locked', $1)
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
              [body.prelim_locked ? "1" : "0"]
            );
            changes.push(body.prelim_locked ? "예선 마감" : "예선 마감 해제");
          }
          if (typeof body.blind_mode === "boolean") {
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('blind_mode', $1)
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
              [body.blind_mode ? "1" : "0"]
            );
            changes.push(body.blind_mode ? "블라인드 모드 ON" : "블라인드 모드 OFF");
          }
          if (typeof body.winner_announced === "boolean") {
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('winner_announced', $1)
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
              [body.winner_announced ? "1" : "0"]
            );
            if (body.winner_announced) {
              await client.query(
                `INSERT INTO settings (key, value) VALUES ('blind_mode', '0')
                 ON CONFLICT (key) DO UPDATE SET value = '0'`
              );
            }
            changes.push(body.winner_announced ? "최종 우승 발표" : "최종 우승 발표 해제");
          }

          if (changes.length > 0) {
            await logAudit(
              client,
              "admin",
              null,
              "관리자(본부)",
              "UPDATE_CONTROLS",
              "settings",
              null,
              changes.join(", ")
            );
          }
          await client.query("COMMIT");
          const snap = await computeFullSnapshot(false);
          return jsonResponse({ settings: snap.settings });
        } catch (err) {
          await client.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          client.release();
        }
      }

      if (method === "POST" && path === "/api/admin/final-scores") {
        const body = await readJsonBody(req);
        const scores: Array<{ team_id: number; rank: number | null; points: number }> =
          Array.isArray(body.scores) ? body.scores : [];
        const preset = Array.isArray(body.preset) && body.preset.length === 6 ? body.preset : null;
        const announceWinner = Boolean(body.announce_winner);

        const client = await db.pool.connect();
        try {
          await client.query("BEGIN");
          if (preset) {
            const presetStr = preset.map((x: unknown) => String(Number(x || 0))).join(",");
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('final_points_preset', $1)
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
              [presetStr]
            );
          }

          const summaryParts: string[] = [];
          for (const item of scores) {
            const tid = Number(item.team_id);
            const rankVal =
              item.rank === null || item.rank === undefined || String(item.rank) === ""
                ? null
                : Number(item.rank);
            const ptsVal = Number(item.points || 0);
            await client.query(
              `INSERT INTO final_scores (team_id, rank, points, updated_at)
               VALUES ($1, $2, $3, NOW())
               ON CONFLICT (team_id) DO UPDATE
               SET rank = EXCLUDED.rank, points = EXCLUDED.points, updated_at = NOW()`,
              [tid, rankVal, ptsVal]
            );
            summaryParts.push(
              rankVal !== null ? `${tid}조(${rankVal}등/${ptsVal}점)` : `${tid}조(${ptsVal}점)`
            );
          }

          if (announceWinner) {
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('winner_announced', '1')
               ON CONFLICT (key) DO UPDATE SET value = '1'`
            );
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('blind_mode', '0')
               ON CONFLICT (key) DO UPDATE SET value = '0'`
            );
          }

          await logAudit(
            client,
            "admin",
            null,
            "관리자(본부)",
            announceWinner ? "ANNOUNCE_WINNER" : "UPDATE_FINAL_SCORES",
            "final_scores",
            null,
            (announceWinner ? "최종 점수 저장 및 우승 발표: " : "최종 6조 대결 점수 저장: ") +
              summaryParts.join(", ")
          );
          await client.query("COMMIT");
          return jsonResponse(await computeFullSnapshot(false));
        } catch (err) {
          await client.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          client.release();
        }
      }

      if (method === "PUT" && path === "/api/admin/settings") {
        const body = await readJsonBody(req);
        const client = await db.pool.connect();
        try {
          await client.query("BEGIN");
          const changed: string[] = [];

          if (body.event_title && String(body.event_title).trim()) {
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('event_title', $1)
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
              [String(body.event_title).trim()]
            );
            changed.push("행사 제목");
          }
          if (body.admin_pin && String(body.admin_pin).trim()) {
            const pin = String(body.admin_pin).trim();
            if (pin.length < 4) {
              await client.query("ROLLBACK");
              return errorResponse("관리자 PIN은 4자리 이상이어야 합니다.", 400);
            }
            await client.query(
              `INSERT INTO settings (key, value) VALUES ('admin_pin', $1)
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
              [pin]
            );
            changed.push("관리자 PIN");
          }
          if (Array.isArray(body.teams)) {
            for (const t of body.teams) {
              const name = String(t.name ?? "").trim();
              const color = String(t.color ?? "#3B82F6").trim();
              if (!name) {
                await client.query("ROLLBACK");
                return errorResponse("조 이름은 비워둘 수 없습니다.", 400);
              }
              await client.query("UPDATE teams SET name = $1, color = $2 WHERE id = $3", [
                name,
                color,
                Number(t.id),
              ]);
            }
            changed.push("6개 조 정보");
          }
          if (Array.isArray(body.booths)) {
            for (const b of body.booths) {
              const name = String(b.name ?? "").trim();
              const loc = String(b.location ?? "").trim();
              const pin = String(b.pin ?? "").trim();
              if (!name || pin.length < 4) {
                await client.query("ROLLBACK");
                return errorResponse("부스 이름과 4자리 이상 PIN을 입력해 주세요.", 400);
              }
              await client.query(
                "UPDATE booths SET name = $1, location = $2, pin = $3 WHERE id = $4",
                [name, loc, pin, Number(b.id)]
              );
            }
            changed.push("8개 부스 정보");
          }

          if (changed.length > 0) {
            await logAudit(
              client,
              "admin",
              null,
              "관리자(본부)",
              "UPDATE_SETTINGS",
              "settings",
              null,
              "설정 변경: " + changed.join(", ")
            );
          }
          await client.query("COMMIT");
          return jsonResponse(await getAdminDashboard());
        } catch (err) {
          await client.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          client.release();
        }
      }

      if (method === "POST" && path === "/api/admin/reset") {
        const body = await readJsonBody(req);
        if (!body.confirm) return errorResponse("초기화 확인이 필요합니다.", 400);
        const client = await db.pool.connect();
        try {
          await client.query("BEGIN");
          await client.query("DELETE FROM match_records");
          await client.query("DELETE FROM mission_records");
          await client.query("UPDATE final_scores SET rank = NULL, points = 0, updated_at = NOW()");
          await client.query(
            `INSERT INTO settings (key, value) VALUES
              ('prelim_locked', '0'),
              ('blind_mode', '0'),
              ('winner_announced', '0')
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`
          );
          await logAudit(
            client,
            "admin",
            null,
            "관리자(본부)",
            "RESET_SCORES",
            "all",
            null,
            "대회 점수 전체 초기화 실행"
          );
          await client.query("COMMIT");
          return jsonResponse({ ok: true });
        } catch (err) {
          await client.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          client.release();
        }
      }

      if (method === "DELETE" && path.startsWith("/api/admin/records/")) {
        const parts = path.split("/").filter(Boolean); // ['api','admin','records',type,id]
        if (parts.length !== 5) return errorResponse("잘못된 삭제 경로입니다.", 400);
        const delResult = await deleteRecordTx(parts[3], Number(parts[4]), "admin", null, null);
        if (!delResult.ok) return errorResponse(delResult.error!, delResult.status!);
        return jsonResponse(delResult.data);
      }
    }

    return errorResponse("존재하지 않는 API 경로입니다.", 404);
  } catch (err: any) {
    console.error("API error:", err);
    return errorResponse(`서버 오류: ${err?.message || "알 수 없는 오류"}`, 500);
  }
};

async function deleteRecordTx(
  recordType: string,
  recordId: number,
  actorType: "booth" | "admin",
  actorId: number | null,
  enforceBoothId: number | null
): Promise<{ ok: boolean; status?: number; error?: string; data?: Record<string, unknown> }> {
  if (recordType !== "match" && recordType !== "mission") {
    return { ok: false, status: 400, error: "유효하지 않은 기록 유형입니다." };
  }

  const client = await db.pool.connect();
  try {
    await client.query("BEGIN");

    if (enforceBoothId !== null) {
      const lockRow = await client.query("SELECT value FROM settings WHERE key = 'prelim_locked'");
      if (lockRow.rows[0]?.value === "1") {
        await client.query("ROLLBACK");
        return { ok: false, status: 403, error: "예선이 마감되어 기록을 취소할 수 없습니다." };
      }
    }

    let actorName = "관리자(본부)";
    if (actorType === "booth" && actorId !== null) {
      const b = await client.query("SELECT name FROM booths WHERE id = $1", [actorId]);
      actorName = b.rows[0]?.name ?? `${actorId}번 부스`;
    }

    if (recordType === "match") {
      const recRes = await client.query(
        "SELECT * FROM match_records WHERE id = $1 AND is_deleted = FALSE FOR UPDATE",
        [recordId]
      );
      if (recRes.rows.length === 0) {
        await client.query("ROLLBACK");
        return { ok: false, status: 400, error: "이미 삭제되었거나 존재하지 않는 대결 기록입니다." };
      }
      const rec = recRes.rows[0];
      if (enforceBoothId !== null && Number(rec.booth_id) !== enforceBoothId) {
        await client.query("ROLLBACK");
        return { ok: false, status: 403, error: "다른 부스의 기록은 취소할 수 없습니다." };
      }

      await client.query(
        "UPDATE match_records SET is_deleted = TRUE, deleted_at = NOW(), deleted_by = $1 WHERE id = $2",
        [actorName, recordId]
      );
      await logAudit(
        client,
        actorType,
        actorId,
        actorName,
        "DELETE_MATCH",
        "match",
        recordId,
        `대결 기록 #${recordId} 취소(삭제)`,
        { booth_id: Number(rec.booth_id) }
      );
      await client.query("COMMIT");
      return { ok: true, data: { deleted: true, record_type: "match", id: recordId } };
    } else {
      const recRes = await client.query(
        "SELECT * FROM mission_records WHERE id = $1 AND is_deleted = FALSE FOR UPDATE",
        [recordId]
      );
      if (recRes.rows.length === 0) {
        await client.query("ROLLBACK");
        return { ok: false, status: 400, error: "이미 삭제되었거나 존재하지 않는 미션 기록입니다." };
      }
      const rec = recRes.rows[0];
      const recBooth = Number(rec.booth_id);
      const recTeam = Number(rec.team_id);
      if (enforceBoothId !== null && recBooth !== enforceBoothId) {
        await client.query("ROLLBACK");
        return { ok: false, status: 403, error: "다른 부스의 기록은 취소할 수 없습니다." };
      }

      await client.query("SELECT pg_advisory_xact_lock($1, $2)", [recBooth, recTeam]);
      const sumRes = await client.query(
        `SELECT COALESCE(SUM(delta), 0)::int AS total
         FROM mission_records
         WHERE booth_id = $1 AND team_id = $2 AND is_deleted = FALSE`,
        [recBooth, recTeam]
      );
      const afterTotal = Number(sumRes.rows[0].total || 0) - Number(rec.delta);
      if (afterTotal < 0) {
        await client.query("ROLLBACK");
        return {
          ok: false,
          status: 400,
          error: "이 기록을 취소하면 해당 조의 미션 점수가 0 미만이 되어 취소할 수 없습니다.",
        };
      }

      await client.query(
        "UPDATE mission_records SET is_deleted = TRUE, deleted_at = NOW(), deleted_by = $1 WHERE id = $2",
        [actorName, recordId]
      );
      await logAudit(
        client,
        actorType,
        actorId,
        actorName,
        "DELETE_MISSION",
        "mission",
        recordId,
        `미션 기록 #${recordId} 취소(삭제) (잔여 ${afterTotal}점)`,
        { booth_id: recBooth, team_id: recTeam }
      );
      await client.query("COMMIT");
      return { ok: true, data: { deleted: true, record_type: "mission", id: recordId } };
    }
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export const config: Config = {
  path: "/api/*",
};
