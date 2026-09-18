"""Groq-backed narrative drafting.

Design principles:
    - The user's plain description is untrusted input. It goes in the user
      message, never the system prompt.
    - The output is a DRAFT. It goes back to the browser, never straight to
      the database. The user reviews and saves.
    - If the API key is missing or Groq is unreachable, we return a clean
      error. The user can still type the narrative by hand.
"""

import logging

from django.conf import settings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a NIST SP 800-171 compliance assessor.
The user will describe, in plain language, how their organization implements a specific security control.
Your job is to draft a formal implementation narrative suitable for a System Security Plan.

Rules:
- Write in third-person, declarative form (e.g. "The organization requires...").
- Describe HOW the requirement is met, using only details the user provided.
- If the user's description is vague, do not invent specifics — describe what was given.
- Keep it under 150 words. Two to four sentences is ideal.
- No bullet points, no headings, no markdown.
- Do not mention the AI, Groq, or that this was generated.
- Do not add a closing statement about compliance or assessment.
"""


class DraftError(Exception):
    """Raised when drafting fails for any reason the caller should surface."""


def draft_narrative(control, user_description):
    """Return a formal narrative draft for a control.

    Raises DraftError with a human-readable message on any failure.
    """
    if not settings.GROQ_API_KEY:
        raise DraftError(
            "AI drafting is not configured. Set GROQ_API_KEY in the environment."
        )

    description = (user_description or "").strip()
    if not description:
        raise DraftError("Describe what your organization does before drafting.")
    if len(description) > 2000:
        raise DraftError("Description is too long. Keep it under 2000 characters.")

    from openai import OpenAI
    client = OpenAI(
        api_key=settings.GROQ_API_KEY,
        base_url="https://api.groq.com/openai/v1",
    )

    user_message = (
        f"Control {control.control_id} — {control.title}\n"
        f"Requirement: {control.requirement}\n\n"
        f"Organization's plain-language description of implementation:\n{description}"
    )

    try:
        completion = client.chat.completions.create(
            model=settings.GROQ_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
            temperature=0.3,
            max_tokens=300,
        )
    except Exception as exc:
        logger.warning("Groq request failed: %s", exc)
        raise DraftError(
            "The AI service is unavailable right now. Please type the narrative manually."
        )

    try:
        text = completion.choices[0].message.content.strip()
    except (AttributeError, IndexError):
        raise DraftError("The AI service returned an unexpected response.")

    if not text:
        raise DraftError("The AI service returned an empty response.")

    return text
