import requests
import datetime
import json
import time
import sys

if __package__:     # Azure Function: imported as part of the MISP2Sentinel package
    from . import config
    from .constants import *
else:               # script.py
    import config
    from constants import *


class UploadError(RuntimeError):
    """Sentinel did not accept an upload request; the upload was stopped."""


class RequestManager:
    def __init__(self, total_indicators, logger, tenant):
        self.total_indicators = total_indicators
        self.logger = logger
        self.tenant = tenant

    def __enter__(self):
        access_token = self._get_access_token(
            config.ms_auth[TENANT],
            config.ms_auth[CLIENT_ID],
            config.ms_auth[CLIENT_SECRET],
            config.ms_auth[SCOPE])
        if not access_token:
            raise RuntimeError("Failed to obtain access token")
        self.headers = {"Authorization": f"Bearer {access_token}", "user-agent": config.ms_useragent, "content-type": "application/json"}
        self.headers_expiration_time = self._get_timestamp() + 3500
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        pass

    def _get_access_token(self, tenant, client_id, client_secret, scope):
        data = {
            CLIENT_ID: client_id,
            'scope': scope,
            CLIENT_SECRET: client_secret,
            'grant_type': 'client_credentials'
        }

        try:
            access_token_response = requests.post(
                f'https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token',
                data=data,
                timeout=60
            ).json()
            if ACCESS_TOKEN in access_token_response:
                access_token = access_token_response[ACCESS_TOKEN]
                return access_token
            elif "error" in access_token_response:
                self.logger.error("Exiting. Error: {}".format(access_token_response["error_description"]))
                sys.exit("Exiting. Error: {}".format(access_token_response["error_description"]))
            else:
                self.logger.error("Exiting. No access token {} found.".format(ACCESS_TOKEN))
                sys.exit("Exiting. No access token {} found.".format(ACCESS_TOKEN))
        except requests.exceptions.RequestException as err:
            self.logger.error(f"Failed to get access token: {err}")
        except Exception as e:
            self.logger.error(f"An unexpected error occurred: {e}")

    def upload_indicators(self, parsed_indicators):
        """Upload the indicators in batches and return (accepted, rejected).
        HTTP 429, 5xx, timeouts and connection errors are retried up to ms_upload_max_retries times.
        Raises UploadError on any other error, or when the retries are used up."""
        batch_size = config.ms_max_indicators_request
        max_retries = config.ms_upload_max_retries
        safe_margin = 3

        workspace_id = config.ms_auth["workspace_id"]
        api_version = config.ms_api_version
        if config.ms_auth["new_upload_api"]:
            request_url = f"https://api.ti.sentinel.azure.com/workspaces/{workspace_id}/threat-intelligence-stix-objects:upload?api-version={api_version}"
            indicator_value_key = "stixobjects"
        else:
            request_url = f"https://sentinelus.azure-api.net/{workspace_id}/threatintelligence:upload-indicators?api-version={api_version}"
            indicator_value_key = "value"

        total = len(parsed_indicators)
        accepted = 0
        rejected = 0
        requests_number = 0
        start_timestamp = self._get_timestamp()

        for offset in range(0, total, batch_size):
            batch = parsed_indicators[offset:offset + batch_size]
            request_body = {"sourcesystem": config.sourcesystem, indicator_value_key: batch}
            attempt = 0

            while True:
                # Client-side throttle: at most ms_max_requests_minute requests per 60 seconds
                if requests_number >= config.ms_max_requests_minute:
                    sleep_time = (60 + safe_margin) - (self._get_timestamp() - start_timestamp)
                    if sleep_time > 0:
                        self.logger.info("Pausing upload for API request limit {}".format(sleep_time))
                        time.sleep(sleep_time)
                    requests_number = 0
                    start_timestamp = self._get_timestamp()

                self._update_headers_if_expired()
                requests_number += 1
                try:
                    response = requests.post(request_url, headers=self.headers, json=request_body, timeout=config.ms_upload_timeout)
                    status = response.status_code
                    failure = "HTTP {}".format(status)
                    self.logger.debug("{} - {}".format(status, response.text))
                except requests.exceptions.RequestException as e:
                    status = None   # timeout or connection error: retry
                    failure = "{}: {}".format(type(e).__name__, e)

                if status == 200:
                    batch_rejected = self._count_rejected(response, len(batch))
                    rejected += batch_rejected
                    accepted += len(batch) - batch_rejected
                    self.logger.info("Indicators sent - request number: {} / indicators: {} / rejected: {} / remaining: {}".format(
                        requests_number, len(batch), batch_rejected, total - offset - len(batch)))
                    break

                if status is not None and status != 429 and status < 500:
                    # 400, 401, 403, 404, ...: retrying will not help
                    message = "Error when submitting indicators. {} {}".format(failure, response.text[:1000])
                    self.logger.error(message)
                    raise UploadError(message)

                attempt += 1
                if attempt > max_retries:
                    message = "Giving up on batch at offset {} after {} retries. Last error: {}".format(offset, max_retries, failure)
                    self.logger.error(message)
                    raise UploadError(message)

                if status == 429:
                    wait = self._retry_after(response, default=60) + safe_margin
                    self.logger.warning("Rate limit exceeded. Retrying after {} seconds (retry {}/{}).".format(wait, attempt, max_retries))
                else:
                    wait = min(2 ** attempt * 5, 120)
                    self.logger.warning("Upload failed ({}). Retrying after {} seconds (retry {}/{}).".format(failure, wait, attempt, max_retries))
                time.sleep(wait)

        return accepted, rejected

    def _count_rejected(self, response, batch_length):
        """Number of indicators in the batch that Sentinel reported as invalid."""
        try:
            body = response.json()
            errors = body.get("errors")
        except (ValueError, AttributeError):     # Empty or non-object body: nothing was rejected
            return 0
        if not errors:
            return 0
        if config.sentinel_write_response:
            with open("sentinel_response.txt", "a") as fp:
                fp.write(json.dumps(body, indent=4))
        self.logger.error("Sentinel rejected {} of {} indicators in the batch: {}".format(
            len(errors), batch_length, json.dumps(errors)[:2000]))
        return len(errors)

    def _retry_after(self, response, default):
        """Seconds to wait, from the Retry-After header or the error message ('... Try again in N seconds.')."""
        header = response.headers.get("Retry-After", "")
        if header.isdigit():
            return int(header)
        try:
            return int(response.json()["message"].split()[-2])
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            return default

    def _update_headers_if_expired(self):
        if self._get_timestamp() > self.headers_expiration_time:
            access_token = self._get_access_token(
                config.ms_auth[TENANT],
                config.ms_auth[CLIENT_ID],
                config.ms_auth[CLIENT_SECRET],
                config.ms_auth[SCOPE])
            if not access_token:
                raise RuntimeError("Failed to refresh access token")
            self.headers = {"Authorization": f"Bearer {access_token}", "user-agent": config.ms_useragent, "content-type": "application/json"}
            self.headers_expiration_time = self._get_timestamp() + 3500

    @staticmethod
    def _get_timestamp():
        return datetime.datetime.now().timestamp()
