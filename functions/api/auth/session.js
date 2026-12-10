
async function hashSessionToken(token) {
  const data = new TextEncoder().encode(token);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getSessionToken(request) {
  const cookieHeader = request.headers.get("Cookie") || "";

  const cookies = cookieHeader.split(";");

  for (const cookie of cookies) {
    const [name, ...valueParts] = cookie.trim().split("=");

    if (name === "coach_session") {
      return valueParts.join("=");
    }
  }

  return null;
}

export async function getAuthenticatedCoach(request, env) {
  try {
    const token = getSessionToken(request);

    if (!token || token.length > 100) {
      return null;
    }

    const tokenHash = await hashSessionToken(token);

    const coach = await env.DB.prepare(
      `SELECT
        coaches.id,
        coaches.username,
        coaches.role
       FROM coach_sessions
       INNER JOIN coaches
         ON coaches.id = coach_sessions.coach_id
       WHERE coach_sessions.token_hash = ?
         AND coach_sessions.expires_at > ?
         AND coaches.active = 1`
    )
      .bind(tokenHash, new Date().toISOString())
      .first();

    return coach || null;
  } catch {
    return null;
  }
}

export function unauthorizedResponse() {
  return Response.json(
    {
      success: false,
      message: "Authentication required."
    },
    {
      status: 401,
      headers: {
        "Cache-Control": "no-store"
      }
    }
  );
}
