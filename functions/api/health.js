
export async function onRequestGet({ env }) {
  try {
    const result = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM plays"
    ).first();

    return Response.json({
      success: true,
      message: "Fremont Basketball HQ API is running.",
      database: "connected",
      playsTable: "available",
      totalPlays: result.total
    });
  } catch (error) {
    return Response.json(
      {
        success: false,
        message: "Database connection failed.",
        error: error.message
      },
      { status: 500 }
    );
  }
}
