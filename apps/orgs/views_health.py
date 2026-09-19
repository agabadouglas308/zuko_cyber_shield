"""Health check for uptime monitors and load balancers.

Returns 200 if the app and database are reachable, 503 otherwise.
"""

from django.db import connection
from django.http import JsonResponse


def healthz(request):
    status = {"app": "ok", "db": "unknown"}
    code = 200

    try:
        with connection.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        status["db"] = "ok"
    except Exception as e:
        status["db"] = "error"
        status["db_error"] = str(e)[:200]
        code = 503

    return JsonResponse(status, status=code)
