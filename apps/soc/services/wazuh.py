"""Client for the Wazuh manager REST API.

Handles token acquisition, automatic re-authentication on 401, and exposes
convenience methods for the endpoints the SOC platform uses.
"""

import logging

import requests
import urllib3
from django.conf import settings

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)


class WazuhError(Exception):
    """Raised when the Wazuh API returns an error or is unreachable."""


class WazuhClient:
    def __init__(self):
        self.url = settings.WAZUH_URL.rstrip("/")
        self.user = settings.WAZUH_USER
        self.password = settings.WAZUH_PASSWORD
        self.verify = settings.WAZUH_VERIFY_SSL
        self._token = None

    def _authenticate(self):
        try:
            r = requests.post(
                f"{self.url}/security/user/authenticate?raw=true",
                auth=(self.user, self.password),
                verify=self.verify,
                timeout=10,
            )
        except requests.RequestException as exc:
            raise WazuhError(f"Cannot reach Wazuh at {self.url}: {exc}") from exc

        if r.status_code != 200:
            raise WazuhError(
                f"Wazuh authentication failed (HTTP {r.status_code}). "
                f"Check WAZUH_USER / WAZUH_PASSWORD."
            )

        self._token = r.text.strip()
        logger.debug("Wazuh token acquired (length %d)", len(self._token))
        return self._token

    def _headers(self):
        if not self._token:
            self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    def _request(self, method, path, **kwargs):
        url = f"{self.url}{path}"
        try:
            r = requests.request(
                method, url,
                headers=self._headers(),
                verify=self.verify,
                timeout=15,
                **kwargs,
            )
        except requests.RequestException as exc:
            raise WazuhError(f"Wazuh request failed: {exc}") from exc

        if r.status_code == 401:
            self._authenticate()
            r = requests.request(
                method, url,
                headers=self._headers(),
                verify=self.verify,
                timeout=15,
                **kwargs,
            )

        if r.status_code >= 400:
            raise WazuhError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:200]}")

        return r.json()

    def get(self, path, **params):
        return self._request("GET", path, params=params)

    def put(self, path, params=None, json=None):
        return self._request("PUT", path, params=params, json=json)

    def post(self, path, json=None):
        return self._request("POST", path, json=json)

    def manager_info(self):
        return self.get("/manager/info")["data"]["affected_items"][0]

    def agents(self, limit=1000, offset=0):
        return self.get("/agents", limit=limit, offset=offset)["data"]["affected_items"]

    def agent_groups(self):
        return self.get("/groups")["data"]["affected_items"]

    def rules(self, limit=200):
        return self.get("/rules", limit=limit)["data"]["affected_items"]

    # -- Security Configuration Assessment (SCA) --------------------------

    def sca_policies(self, agent_id):
        """Return SCA policies for an agent."""
        return self.get(f"/sca/{agent_id}")["data"]["affected_items"]

    def sca_checks(self, agent_id, policy_id, limit=2000):
        """Return the individual checks for one policy on one agent."""
        return self.get(
            f"/sca/{agent_id}/checks/{policy_id}", limit=limit,
        )["data"]["affected_items"]
