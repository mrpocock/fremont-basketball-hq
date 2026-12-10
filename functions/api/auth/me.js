
import {
  getAuthenticatedCoach,
  unauthorizedResponse
} from "./session.js";

export async function onRequestGet({ request, env }) {
  const coach = await getAuthenticatedCoach(request, env);

  if (!coach) {
    return unauthorizedResponse();
  }

  return Response.json(
    {
      success: true,
      coach: {
        id: coach.id,
        username: coach.username,
        role: coach.role
      }
    },
    {
      headers: {
        "Cache-Control": "no-store"
      }
    }
  );
}
