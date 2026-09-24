"""Execute response actions against the Wazuh manager.

Every call creates a ResponseAction row first, then updates it with the
outcome. The model is the audit trail; the service is the executor.
"""

import json
import logging

from django.conf import settings
from django.utils import timezone

from apps.soc.models import ResponseAction
from apps.soc.services import WazuhClient, WazuhError

logger = logging.getLogger(__name__)


# Maps our ActionType to the Wazuh active-response command name and how to
# build its arguments. The command must be configured in the Wazuh manager's
# ossec.conf; if it isn't, Wazuh returns an error and we record it.
COMMANDS = {
    ResponseAction.ActionType.BLOCK_IP: {
        "command": "firewall-drop",
        "args": lambda target, params: [target],
    },
    ResponseAction.ActionType.ISOLATE_HOST: {
        "command": "host-isolation",
        "args": lambda target, params: [target],
    },
    ResponseAction.ActionType.DISABLE_ACCOUNT: {
        "command": "disable-account",
        "args": lambda target, params: [target],
    },
    ResponseAction.ActionType.RESTART_AGENT: {
        "command": "restart-wazuh",
        "args": lambda target, params: [],
    },
}


def execute_action(
    *, organization, action_type, target, user,
    alert=None, agent=None, parameters=None,
):
    """Create a ResponseAction row, call Wazuh, update with outcome.

    Never raises. Returns the ResponseAction in whatever state it ends in.
    """
    action = ResponseAction.objects.create(
        organization=organization,
        alert=alert,
        agent=agent,
        action_type=action_type,
        target=target,
        parameters=parameters or {},
        requested_by=user,
        status=ResponseAction.Status.PENDING,
    )

    cfg = COMMANDS.get(action_type)
    if cfg is None:
        action.status = ResponseAction.Status.FAILED
        action.error_message = f"Unsupported action type: {action_type}"
        action.completed_at = timezone.now()
        action.save()
        return action

    try:
        args = cfg["args"](target, action.parameters)

        # Wazuh 4.14 requires agent targeting as a query parameter, not in the
        # body. Without a target, the API accepts the call but routes nothing.
        params = {}
        if agent and agent.agent_id:
            params["agents_list"] = agent.agent_id

        client = WazuhClient()
        response = client.put(
            "/active-response",
            params=params or None,
            json={
                "command": cfg["command"],
                "arguments": args,
            },
        )
        action.status = ResponseAction.Status.SUCCESS
        action.wazuh_response = json.dumps(response)[:4000]
    except WazuhError as exc:
        action.status = ResponseAction.Status.FAILED
        action.error_message = str(exc)[:2000]
        logger.warning("Response action failed: %s", exc)
    except Exception as exc:  # noqa: BLE001 — never let a response action crash the view
        action.status = ResponseAction.Status.FAILED
        action.error_message = f"Unexpected error: {exc}"[:2000]
        logger.exception("Unexpected error executing response action")

    action.completed_at = timezone.now()
    action.save()
    return action
