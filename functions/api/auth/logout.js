
async function hashSessionToken(token) {
  const data = new TextEncoder().encode(token);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getSessionToken(request) {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const cookie of cookieHeader.split(";")) {
    const [name, ...valueParts] = cookie.trim().split("=");

    if (name === "coach_session") {
      return valueParts.join("=");
    }
  }

  return null;
}

export async function onRequestPost({ request, env }) {
  try {
    const token = getSessionToken(request);

    if (token && token.length <= 100) {
      const tokenHash = await hashSessionToken(token);

      await env.DB.prepare(
        "DELETE FROM coach_sessions WHERE token_hash = ?"
      )
        .bind(tokenHash)
        .run();
    }

    return Response.json(
      {
        success: true,
        message: "Logged out successfully."
      },
      {
        headers: {
          "Set-Cookie": "coach_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
          "Cache-Control": "no-store"
        }
      }
    );
  } catch (error) {
    return Response.json(
      {
        success: false,
        message: "Unable to complete logout."
      },
      { status: 500 }
    );
  }
}
