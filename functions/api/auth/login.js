
function base64UrlToBytes(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const binary = atob(base64);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function bytesToBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

async function hashSessionToken(token) {
  const data = new TextEncoder().encode(token);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") {
      return false;
    }

    const iterations = Number(parts[1]);

    if (
      !Number.isInteger(iterations) ||
      iterations < 100000 ||
      iterations > 600000
    ) {
      return false;
    }

    const salt = base64UrlToBytes(parts[2]);
    const expectedHash = base64UrlToBytes(parts[3]);

    if (salt.length !== 16 || expectedHash.length !== 32) {
      return false;
    }

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations,
        hash: "SHA-256"
      },
      key,
      256
    );

    const actualHash = new Uint8Array(derivedBits);

    let difference = 0;

    for (let i = 0; i < expectedHash.length; i++) {
      difference |= actualHash[i] ^ expectedHash[i];
    }

    return difference === 0;
  } catch {
    return false;
  }
}

export async function onRequestPost({ request, env }) {
  try {
    const body = await request.json();

    const username = String(body.username || "")
      .trim()
      .toLowerCase();

    const password = String(body.password || "");

    if (
      username.length < 1 ||
      username.length > 50 ||
      password.length < 1 ||
      password.length > 256
    ) {
      return Response.json(
        { success: false, message: "Invalid username or password." },
        { status: 400 }
      );
    }

    const coach = await env.DB.prepare(
      `SELECT id, username, password_hash, role
       FROM coaches
       WHERE username = ? AND active = 1`
    )
      .bind(username)
      .first();

    if (!coach) {
      return Response.json(
        { success: false, message: "Invalid username or password." },
        { status: 401 }
      );
    }

    const passwordIsValid = await verifyPassword(
      password,
      coach.password_hash
    );

    if (!passwordIsValid) {
      return Response.json(
        { success: false, message: "Invalid username or password." },
        { status: 401 }
      );
    }

    const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
    const sessionToken = bytesToBase64Url(tokenBytes);
    const tokenHash = await hashSessionToken(sessionToken);

    const expiresAt = new Date(
      Date.now() + 7 * 24 * 60 * 60 * 1000
    ).toISOString();

    await env.DB.prepare(
      "DELETE FROM coach_sessions WHERE expires_at <= ?"
    )
      .bind(new Date().toISOString())
      .run();

    await env.DB.prepare(
      `INSERT INTO coach_sessions (token_hash, coach_id, expires_at)
       VALUES (?, ?, ?)`
    )
      .bind(tokenHash, coach.id, expiresAt)
      .run();

    return Response.json(
      {
        success: true,
        message: "Login successful.",
        coach: {
          id: coach.id,
          username: coach.username,
          role: coach.role
        }
      },
      {
        headers: {
          "Set-Cookie": `coach_session=${sessionToken}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`,
          "Cache-Control": "no-store"
        }
      }
    );
  } catch (error) {
    return Response.json(
      {
        success: false,
        message: "Unable to process login."
      },
      { status: 500 }
    );
  }
}
