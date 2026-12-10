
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

async function createPasswordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const hash = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 310000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return [
    "pbkdf2",
    "310000",
    bytesToBase64Url(salt),
    bytesToBase64Url(new Uint8Array(hash))
  ].join("$");
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.COACH_SETUP_SECRET) {
      return Response.json(
        {
          success: false,
          message: "Account setup is not configured."
        },
        { status: 503 }
      );
    }

    const suppliedSecret = request.headers.get("X-Setup-Secret");

    if (
      !suppliedSecret ||
      suppliedSecret.length > 256 ||
      suppliedSecret !== env.COACH_SETUP_SECRET
    ) {
      return Response.json(
        {
          success: false,
          message: "Unauthorized."
        },
        { status: 401 }
      );
    }

    const existing = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM coaches"
    ).first();

    if (existing.total > 0) {
      return Response.json(
        {
          success: false,
          message: "Initial setup has already been completed."
        },
        { status: 403 }
      );
    }

    const body = await request.json();

    const username = String(body.username || "")
      .trim()
      .toLowerCase();

    const password = String(body.password || "");

    if (!/^[a-z0-9._-]{3,30}$/.test(username)) {
      return Response.json(
        {
          success: false,
          message: "Username must be 3–30 characters and use letters, numbers, dots, underscores, or hyphens."
        },
        { status: 400 }
      );
    }

    if (
      password.length < 12 ||
      password.length > 128
    ) {
      return Response.json(
        {
          success: false,
          message: "Password must be between 12 and 128 characters."
        },
        { status: 400 }
      );
    }

    const passwordHash = await createPasswordHash(password);

    await env.DB.prepare(
      `INSERT INTO coaches (username, password_hash, role)
       VALUES (?, ?, 'admin')`
    )
      .bind(username, passwordHash)
      .run();

    return Response.json(
      {
        success: true,
        message: "Initial coach account created.",
        username
      },
      {
        status: 201,
        headers: {
          "Cache-Control": "no-store"
        }
      }
    );

  } catch (error) {
    console.error("Coach setup error:", error);

    return Response.json(
      {
        success: false,
        message: "Setup failed.",
        diagnostic: error.message
      },
      { status: 500 }
    );
  }
