
import {
  getAuthenticatedCoach,
  unauthorizedResponse
} from "../auth/session.js";

const VALID_STATUSES = ["draft", "published", "private"];

function jsonResponse(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function validatePlay(data) {
  if (!data || typeof data !== "object") {
    return "Invalid request body.";
  }

  if (
    typeof data.title !== "string" ||
    !data.title.trim()
  ) {
    return "A play title is required.";
  }

  if (
    typeof data.category !== "string" ||
    !data.category.trim()
  ) {
    return "A play category is required.";
  }

  if (
    data.status !== undefined &&
    !VALID_STATUSES.includes(data.status)
  ) {
    return "Status must be draft, published, or private.";
  }

  return null;
}

function cleanText(value) {
  return typeof value === "string" ? value.trim() : "";
}

/*
  GET /api/plays

  Public visitors:
  Published plays only.

  Authenticated coaches:
  All plays, including drafts and private plays.
*/

export async function onRequestGet({ request, env }) {
  try {
    const coach = await getAuthenticatedCoach(request, env);
    const url = new URL(request.url);
    const category = url.searchParams.get("category");

    let query = `
      SELECT
        id,
        title,
        category,
        description,
        instructions,
        teaching_points,
        status,
        created_by,
        updated_by,
        created_at,
        updated_at
      FROM plays
    `;

    const conditions = [];
    const values = [];

    if (!coach) {
      conditions.push("status = 'published'");
    }

    if (category) {
      conditions.push("category = ?");
      values.push(category);
    }

    if (conditions.length > 0) {
      query += " WHERE " + conditions.join(" AND ");
    }

    query += " ORDER BY updated_at DESC, title ASC";

    const result = await env.DB.prepare(query)
      .bind(...values)
      .all();

    return jsonResponse({
      success: true,
      plays: result.results
    });
  } catch (error) {
    console.error("Load plays error:", error);
    return jsonResponse({
      success: false,
      message: "Unable to load plays."
    }, 500);
  }
}

/*
  POST /api/plays

  Creates a new play.
  Coach authentication required.
*/

export async function onRequestPost({ request, env }) {
  const coach = await getAuthenticatedCoach(request, env);

  if (!coach) {
    return unauthorizedResponse();
  }

  const data = await readBody(request);
  const validationError = validatePlay(data);

  if (validationError) {
    return jsonResponse({
      success: false,
      message: validationError
    }, 400);
  }

  const status = data.status || "draft";

  try {
    const result = await env.DB.prepare(`
      INSERT INTO plays (
        title,
        category,
        description,
        instructions,
        teaching_points,
        status,
        created_by,
        updated_by
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      cleanText(data.title),
      cleanText(data.category),
      cleanText(data.description),
      cleanText(data.instructions),
      cleanText(data.teaching_points),
      status,
      coach.id,
      coach.id
    ).run();

    return jsonResponse({
      success: true,
      message: "Play created successfully.",
      id: result.meta.last_row_id
    }, 201);
  } catch (error) {
    console.error("Create play error:", error);
    return jsonResponse({
      success: false,
      message: "Unable to create play."
    }, 500);
  }
}

/*
  PUT /api/plays

  Updates an existing play.
  Coach authentication required.
*/

export async function onRequestPut({ request, env }) {
  const coach = await getAuthenticatedCoach(request, env);

  if (!coach) {
    return unauthorizedResponse();
  }

  const data = await readBody(request);
  const validationError = validatePlay(data);

  if (validationError) {
    return jsonResponse({
      success: false,
      message: validationError
    }, 400);
  }

  const id = Number(data.id);

  if (!Number.isInteger(id) || id < 1) {
    return jsonResponse({
      success: false,
      message: "A valid play ID is required."
    }, 400);
  }

  const status = data.status || "draft";

  try {
    const result = await env.DB.prepare(`
      UPDATE plays
      SET
        title = ?,
        category = ?,
        description = ?,
        instructions = ?,
        teaching_points = ?,
        status = ?,
        updated_by = ?,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).bind(
      cleanText(data.title),
      cleanText(data.category),
      cleanText(data.description),
      cleanText(data.instructions),
      cleanText(data.teaching_points),
      status,
      coach.id,
      id
    ).run();

    if (result.meta.changes === 0) {
      return jsonResponse({
        success: false,
        message: "Play not found."
      }, 404);
    }

    return jsonResponse({
      success: true,
      message: "Play updated successfully."
    });
  } catch (error) {
    console.error("Update play error:", error);
    return jsonResponse({
      success: false,
      message: "Unable to update play."
    }, 500);
  }
}

/*
  DELETE /api/plays

  Deletes an existing play.
  Coach authentication required.
*/

export async function onRequestDelete({ request, env }) {
  const coach = await getAuthenticatedCoach(request, env);

  if (!coach) {
    return unauthorizedResponse();
  }

  const url = new URL(request.url);
  const id = Number(url.searchParams.get("id"));

  if (!Number.isInteger(id) || id < 1) {
    return jsonResponse({
      success: false,
      message: "A valid play ID is required."
    }, 400);
  }

  try {
    const result = await env.DB.prepare(
      "DELETE FROM plays WHERE id = ?"
    ).bind(id).run();

    if (result.meta.changes === 0) {
      return jsonResponse({
        success: false,
        message: "Play not found."
      }, 404);
    }

    return jsonResponse({
      success: true,
      message: "Play deleted successfully."
    });
  } catch (error) {
    console.error("Delete play error:", error);
    return jsonResponse({
      success: false,
      message: "Unable to delete play."
    }, 500);
  }
}
