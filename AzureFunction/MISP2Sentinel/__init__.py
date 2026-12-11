from pymisp import *
import MISP2Sentinel.config as config
from MISP2Sentinel.RequestManager import RequestManager
from MISP2Sentinel.RequestObject import RequestObject_Event, RequestObject_Indicator
from MISP2Sentinel.constants import *
import sys
import os
import datetime
import logging
import time
import azure.functions as func
import requests
import json
from urllib.parse import urlparse, parse_qs

from stix2 import parse, exceptions
import uuid

# The code from here up to "Entry point" is the same in script.py and AzureFunction/MISP2Sentinel/__init__.py.
# Keep both copies in sync.

if config.misp_verifycert is False:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def already_in_sentinel(stix_pattern, session):
    pattern = stix_pattern.split('=')[0].strip().replace('[', '').replace(']', '').replace(":value", "")
    if "hashes" in pattern:
        pattern = pattern.split(":")[0].strip()
    value = stix_pattern.split('=')[1].strip().replace('[', '').replace(']', '')

    if not session:
        return False

    try:
        url = f"https://management.azure.com/subscriptions/{config.ms_auth.get('subscription_id')}/resourceGroups/{config.ms_auth.get('resourceGroupName')}/providers/Microsoft.OperationalInsights/workspaces/{config.ms_auth.get('workspaceName')}/providers/Microsoft.SecurityInsights/threatIntelligence/main/queryIndicators?api-version=2025-09-01"
        payload = {"keywords": value,
                   "pageSize": 1,
                   "includeDisabled": False,
                   "patternTypes": [pattern]}
        resp = session.post(url, json=payload, timeout=50)
        if resp.status_code != 200:
            return False

        try:
            body = resp.json()
        except Exception:
            return False

        if isinstance(body, dict):
            if body.get("value"):
                return len(body.get("value")) > 0
            if body.get("results"):
                return len(body.get("results")) > 0
        return False
    except Exception:
        return False


def _get_sentinel_session(rm):
    access_token = rm._get_access_token(
        config.ms_auth[TENANT], config.ms_auth[CLIENT_ID], config.ms_auth[CLIENT_SECRET], config.ms_auth[SCOPE]
    )
    if not access_token:
        return None, 0
    session = requests.Session()
    session.headers.update({
        "Authorization": f"Bearer {access_token}",
        "user-agent": config.ms_useragent,
        "content-type": "application/json"
    })
    expiry = datetime.datetime.now().timestamp() + 3500
    return session, expiry


def _refresh_sentinel_session(session, expiry, rm):
    if datetime.datetime.now().timestamp() > expiry:
        access_token = rm._get_access_token(
            config.ms_auth[TENANT], config.ms_auth[CLIENT_ID], config.ms_auth[CLIENT_SECRET], config.ms_auth[SCOPE]
        )
        if access_token:
            session.headers["Authorization"] = f"Bearer {access_token}"
            expiry = datetime.datetime.now().timestamp() + 3500
    return expiry


def _extract_skip_token(body):
    next_link = body.get("nextLink")
    if next_link:
        qs = parse_qs(urlparse(next_link).query)
        token = qs.get("$skipToken") or qs.get("skipToken")
        if token:
            return token[0]
    return body.get("skipToken")


def _delete_sentinel_indicator(name, session):
    url = (
        f"https://management.azure.com/subscriptions/{config.ms_auth.get('subscription_id')}"
        f"/resourceGroups/{config.ms_auth.get('resourceGroupName')}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{config.ms_auth.get('workspaceName')}"
        f"/providers/Microsoft.SecurityInsights/threatIntelligence/main/indicators/{name}"
        f"?api-version={config.ms_delete_api_version}"
    )
    for attempt in range(4):
        try:
            resp = session.delete(url, timeout=30)
        except requests.exceptions.RequestException as e:
            logger.error("Exception deleting indicator {}: {}".format(name, e))
            return False
        if resp.status_code in (200, 204):
            return True
        if resp.status_code == 404:
            logger.debug("Indicator {} already gone (404)".format(name))
            return True
        if resp.status_code == 429:
            retry_after = resp.headers.get("Retry-After")
            try:
                wait = float(retry_after) if retry_after else 2 ** attempt
            except ValueError:
                wait = 2 ** attempt
            logger.warning("Rate-limited deleting {} (attempt {}), sleeping {}s".format(name, attempt + 1, wait))
            time.sleep(wait)
            continue
        logger.error("Failed to delete indicator {}: {} {}".format(
            name, resp.status_code, resp.text[:300] if resp.text else ""))
        return False
    logger.error("Giving up deleting indicator {} after repeated 429s".format(name))
    return False


def get_misp_toids_disabled(timeframe):
    misp = PyMISP(config.misp_domain, config.misp_key, config.misp_verifycert, False)

    logger.info("Querying MISP for attributes with to_ids=False changed in the last {}".format(timeframe))
    results = misp.search(controller='attributes', to_ids=0, timestamp=timeframe,
                          type_attribute=list(UPLOAD_INDICATOR_MISP_ACCEPTED_TYPES), return_format='json')

    attributes = []
    if isinstance(results, dict):
        attributes = results.get("Attribute", results.get("response", {}).get("Attribute", []))
    elif isinstance(results, list):
        attributes = results

    values = []
    for attr in attributes:
        v = attr.get("value", "")
        if v and v not in values:
            values.append(v)

    logger.info("Found {} unique attribute values with to_ids recently set to False".format(len(values)))
    return values


def delete_indicators_from_sentinel(values):
    rm = RequestManager(0, logger, config.ms_auth[TENANT])
    session, expiry = _get_sentinel_session(rm)
    if not session:
        logger.error("Could not get Sentinel access token for to_ids verification")
        return 0, 0

    url = (
        f"https://management.azure.com/subscriptions/{config.ms_auth.get('subscription_id')}"
        f"/resourceGroups/{config.ms_auth.get('resourceGroupName')}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{config.ms_auth.get('workspaceName')}"
        f"/providers/Microsoft.SecurityInsights/threatIntelligence/main/queryIndicators"
        f"?api-version={config.ms_delete_api_version}"
    )

    values_set = set(values)
    to_delete = {}  # value -> indicator name

    skip_token = None
    while True:
        expiry = _refresh_sentinel_session(session, expiry, rm)
        payload = {"pageSize": 100, "includeDisabled": False, "sources": [config.sourcesystem]}
        if skip_token:
            payload["skipToken"] = skip_token
        try:
            resp = session.post(url, json=payload, timeout=60)
            if resp.status_code != 200:
                logger.error("Error querying Sentinel indicators: {}".format(resp.status_code))
                break
            body = resp.json()
        except Exception as e:
            logger.error("Exception querying Sentinel indicators: {}".format(e))
            break

        indicators = body.get("value", [])
        if not indicators:
            break

        for indicator in indicators:
            pattern = indicator.get("properties", {}).get("pattern", "")
            for v in list(values_set):
                if "'{}'".format(v) in pattern:
                    to_delete[v] = indicator.get("name")
                    values_set.discard(v)

        if not values_set:
            break

        skip_token = _extract_skip_token(body)
        if not skip_token:
            break

    deleted_count = 0
    for attr_value, indicator_name in to_delete.items():
        if not indicator_name:
            continue
        if config.dry_run:
            logger.info("Dry run - would delete from Sentinel: {} ({})".format(attr_value, indicator_name))
            deleted_count += 1
            continue
        expiry = _refresh_sentinel_session(session, expiry, rm)
        if _delete_sentinel_indicator(indicator_name, session):
            logger.info("Deleted from Sentinel: {} ({})".format(attr_value, indicator_name))
            deleted_count += 1

    not_found_count = len(values_set)
    for v in values_set:
        logger.debug("Not found in Sentinel: {}".format(v))

    logger.info("to_ids verification complete: {} deleted, {} not found in Sentinel".format(deleted_count, not_found_count))
    return deleted_count, not_found_count


def verify_recent_toids_change():
    values = get_misp_toids_disabled(config.timeframe_toids_change)
    if values:
        return delete_indicators_from_sentinel(values)
    logger.info("No indicators to delete from Sentinel based on to_ids change")
    return 0, 0


def delete_outdated_indicators():
    rm = RequestManager(0, logger, config.ms_auth[TENANT])
    session, expiry = _get_sentinel_session(rm)
    if not session:
        logger.error("Could not get Sentinel access token for outdated indicator deletion")
        return 0, 0

    url = (
        f"https://management.azure.com/subscriptions/{config.ms_auth.get('subscription_id')}"
        f"/resourceGroups/{config.ms_auth.get('resourceGroupName')}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{config.ms_auth.get('workspaceName')}"
        f"/providers/Microsoft.SecurityInsights/threatIntelligence/main/queryIndicators"
        f"?api-version={config.ms_delete_api_version}"
    )

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "sources": [config.sourcesystem],
        "maxValidUntil": now,
        "includeDisabled": False,
        "pageSize": 100,
    }

    processed_names = set()
    total_deleted = 0
    total_failed = 0
    skip_token = None

    while True:
        expiry = _refresh_sentinel_session(session, expiry, rm)
        page_payload = dict(payload)
        if skip_token:
            page_payload["skipToken"] = skip_token
        try:
            resp = session.post(url, json=page_payload, timeout=60)
            if resp.status_code != 200:
                logger.error("Error querying outdated Sentinel indicators: {}".format(resp.status_code))
                break
            body = resp.json()
        except Exception as e:
            logger.error("Exception querying outdated Sentinel indicators: {}".format(e))
            break

        indicators = body.get("value", [])
        if not indicators:
            break

        new_in_batch = 0
        for indicator in indicators:
            name = indicator.get("name", "")
            if not name or name in processed_names:
                continue
            processed_names.add(name)
            new_in_batch += 1

            props = indicator.get("properties", {})
            pattern = props.get("pattern", "")
            valid_until = props.get("validUntil", "")

            if config.dry_run:
                logger.info("Dry run - would delete outdated indicator: {} (validUntil: {}, pattern: {})".format(
                    name, valid_until, pattern))
                continue

            logger.info("Deleting: {} (validUntil: {}, pattern: {})".format(name, valid_until, pattern))
            expiry = _refresh_sentinel_session(session, expiry, rm)
            if _delete_sentinel_indicator(name, session):
                total_deleted += 1
            else:
                total_failed += 1

        skip_token = _extract_skip_token(body)
        if not skip_token:
            break
        if new_in_batch == 0 and not config.dry_run:
            # In live mode the deletes shrink the result set, so a page with no
            # new names means Sentinel is still serving a stale view; stop here.
            break

    if config.dry_run:
        logger.info("Outdated indicator cleanup complete (dry run)")
    else:
        logger.info("Outdated indicator cleanup: {} deleted, {} failed".format(total_deleted, total_failed))
    return total_deleted, total_failed


def init_decaying_cache(misp, event_uuid=None):
    logger.info("Querying MISP for attribute decay scores")

    decaying_cache = {}
    misp_page = 1
    remaining_misp_pages = True
    page_size = 10000
    missing_score_count = 0

    while remaining_misp_pages:
        search_kwargs = dict(
            controller='attributes',
            to_ids=1,
            decayingModel=str(config.misp_decaying_model),
            includeDecayScore=True,
            type_attribute=list(UPLOAD_INDICATOR_MISP_ACCEPTED_TYPES),
            return_format='json',
            limit=page_size,
            page=misp_page
        )
        # When processing a single event, scope the decay query to that event
        # instead of scanning every attribute in the MISP instance.
        if event_uuid:
            search_kwargs["eventid"] = event_uuid

        results = misp.search(**search_kwargs)

        if isinstance(results, list):
            attributes = results
        elif isinstance(results, dict):
            attributes = results.get("Attribute") or results.get("response", {}).get("Attribute", [])
        else:
            attributes = []

        if not attributes:
            remaining_misp_pages = False
            continue

        for attribute in attributes:
            attribute_uuid = attribute.get("uuid")
            if not attribute_uuid:
                continue

            score = None
            try:
                score = float(attribute.get("decay_score", [{}])[0].get("score"))
            except (TypeError, ValueError, IndexError, AttributeError):
                missing_score_count += 1

            current_score = decaying_cache.get(attribute_uuid)
            if current_score is None or (score is not None and score > current_score):
                decaying_cache[attribute_uuid] = score

        remaining_misp_pages = len(attributes) == page_size
        misp_page += 1

    logger.info("Initialized MISP decaying cache with {} unique attribute UUIDs".format(len(decaying_cache)))
    if missing_score_count:
        logger.debug("No usable decay score for {} attribute(s) with decaying model {}. ".format(missing_score_count, config.misp_decaying_model))
    return decaying_cache


def collect_misp_indicators(event_uuid=None):
    """Fetch the MISP events and convert their attributes to STIX indicators.
    The result does not depend on the Sentinel workspace, so it can be uploaded to several workspaces."""
    misp = PyMISP(config.misp_domain, config.misp_key, config.misp_verifycert, False)

    if event_uuid:
        misp_event_filters = {"uuid": event_uuid}
        logger.info("Using event UUID filter: {}".format(event_uuid))
    else:
        misp_event_filters = config.misp_event_filters

    decaying_cache = None
    if config.misp_decaying_score_as_confidence or config.misp_decaying_score_threshold is not None:
        decaying_cache = init_decaying_cache(misp, event_uuid)

    logger.debug("Query MISP for events")
    remaining_misp_pages = True
    indicators = []
    indicator_values = set()
    misp_page = 1

    while remaining_misp_pages:
        try:
            if "limit" in misp_event_filters:
                result = misp.search(controller='events', return_format='json', **misp_event_filters)
                remaining_misp_pages = False # Limits are set in the misp_event_filters
            else:
                result = misp.search(controller='events', return_format='json', **misp_event_filters, limit=config.misp_event_limit_per_page, page=misp_page)

            if len(result) == 0:
                remaining_misp_pages = False
                continue

            logger.info("Received MISP events page {} with {} events".format(misp_page, len(result)))
            page_count = 0
            for event in result:
                misp_event = RequestObject_Event(event["Event"], logger, config.misp_flatten_attributes)

                if config.write_parsed_eventid:
                    logger.info("Processing event {} {}".format(event["Event"]["id"], event["Event"]["info"]))

                for element in misp_event.flatten_attributes:
                    if element["value"] in indicator_values:
                        continue
                    if not (element.get("to_ids", False) and element.get("type", "") in UPLOAD_INDICATOR_MISP_ACCEPTED_TYPES):
                        continue

                    decaying_score = decaying_cache.get(element.get("uuid", "")) if decaying_cache else None
                    if (
                        config.misp_decaying_score_threshold is not None
                        and decaying_score is not None
                        and decaying_score <= config.misp_decaying_score_threshold
                    ):
                        if config.verbose_log:
                            logger.debug("Skipping indicator {} due to low decay score ({})".format(element.get("value"), decaying_score))
                        continue

                    misp_indicator = RequestObject_Indicator(element, misp_event, logger)
                    if config.misp_decaying_score_as_confidence and decaying_score is not None:
                        misp_indicator.confidence = max(0, min(100, int(round(decaying_score))))

                    if misp_indicator.valid_until:
                        try:
                            vu_dt = datetime.datetime.strptime(misp_indicator.valid_until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
                        except Exception:
                            try:
                                vu_dt = datetime.datetime.fromisoformat(misp_indicator.valid_until.replace('Z', '+00:00'))
                            except Exception:
                                logger.debug("Unable to parse valid_until {}, skipping indicator {}".format(misp_indicator.valid_until, element["value"]))
                                continue
                        if vu_dt <= datetime.datetime.now(datetime.timezone.utc):
                            logger.debug("Skipping indicator because valid_until is in the past: {} {}".format(misp_indicator.valid_until, element["value"]))
                            continue

                    if misp_indicator.pattern is None:
                        continue

                    is_custom = element.get("type", "") in MISP_CUSTOM_ATTRIBUTE
                    try:
                        if not is_custom:
                            parse(misp_indicator._get_dict(), allow_custom=False)
                    except exceptions.STIXError as e:
                        logger.error("Skipping invalid STIX indicator {} : {} from MISP event {} .".format(e, element.get("value", ""), misp_event.id))
                        continue

                    if config.verbose_log:
                        logger.debug("Add {} to list of indicators to upload".format(misp_indicator.pattern))
                        if config.misp_decaying_score_as_confidence:
                            logger.debug("Confidence from decaying score: {}".format(misp_indicator.confidence))
                    indicators.append(misp_indicator._get_dict())
                    indicator_values.add(element["value"])
                    page_count += 1

            logger.info("Processed {} indicators from page {} ({} in total)".format(page_count, misp_page, len(indicators)))
            misp_page += 1
        except Exception as e:
            remaining_misp_pages = False
            logger.error("Error when processing data from MISP {} - {} - {}. Continuing with the {} indicators collected so far.".format(
                e, sys.exc_info()[2].tb_lineno, sys.exc_info()[1], len(indicators)))

    return indicators


def upload_to_sentinel(indicators):
    """Upload the indicators to the Sentinel workspace in config.ms_auth.
    Returns (to_upload, accepted, rejected, skipped): the number of indicators selected for upload, accepted
    and rejected by Sentinel, and skipped because they were already in Sentinel.
    Raises UploadError when Sentinel stops accepting requests."""
    indicator_count_match_sentinel = 0

    if config.ms_check_if_exist_in_sentinel:
        rm = RequestManager(0, logger, config.ms_auth[TENANT])
        sentinel_session, sentinel_headers_expiry = _get_sentinel_session(rm)
        if not sentinel_session:
            logger.error("Could not get Sentinel access token for existing indicator check")
        to_upload = []
        for indicator in indicators:
            if sentinel_session:
                sentinel_headers_expiry = _refresh_sentinel_session(sentinel_session, sentinel_headers_expiry, rm)
            start_time = datetime.datetime.now(datetime.timezone.utc)
            in_sentinel = already_in_sentinel(indicator["pattern"], sentinel_session)
            duration = datetime.datetime.now(datetime.timezone.utc) - start_time
            logger.debug("already_in_sentinel check duration for {} {}".format(indicator["pattern"], str(duration)))
            if in_sentinel:
                indicator_count_match_sentinel += 1
                logger.info("Skipping indicator already in Sentinel: {}".format(indicator["pattern"]))
                continue
            to_upload.append(indicator)
    else:
        to_upload = indicators

    if config.write_parsed_indicators:
        write_parsed_indicators(to_upload)

    accepted, rejected = 0, 0
    if config.dry_run:
        logger.info("Dry run. Not uploading {} indicators to Sentinel".format(len(to_upload)))
    elif to_upload:
        with RequestManager(len(to_upload), logger, config.ms_auth[TENANT]) as request_manager:
            logger.info("Start uploading {} indicators".format(len(to_upload)))
            accepted, rejected = request_manager.upload_indicators(to_upload)
            logger.info("Finished uploading indicators: {} accepted, {} rejected".format(accepted, rejected))
    else:
        logger.info("No indicators to upload")

    return len(to_upload), accepted, rejected, indicator_count_match_sentinel


def sync_to_sentinel(indicators, verify_toids, delete_outdated, run_start):
    """Run the selected cleanups and upload the indicators to the Sentinel workspace in config.ms_auth,
    then log the run statistics."""
    if verify_toids:
        logger.info("Running to_ids verification")
        toids_deleted, toids_not_found = verify_recent_toids_change()
    else:
        toids_deleted, toids_not_found = 0, 0

    if delete_outdated:
        logger.info("Running outdated indicator cleanup")
        outdated_deleted, outdated_failed = delete_outdated_indicators()
    else:
        outdated_deleted, outdated_failed = 0, 0

    logger.info("Using Microsoft Upload Indicator API")
    to_upload, accepted, rejected, indicator_count_match_sentinel = upload_to_sentinel(indicators)
    if config.ms_check_if_exist_in_sentinel:
        logger.info("Skipped {} MISP indicators because they were already in Sentinel".format(indicator_count_match_sentinel))

    duration = datetime.datetime.now(datetime.timezone.utc) - run_start
    logger.info("====== Run statistics ======")
    logger.info("  Duration                              : {}".format(str(duration).split(".")[0]))
    logger.info("  Dry run                               : {}".format(bool(config.dry_run)))
    logger.info("  Indicators selected for upload        : {}".format(to_upload))
    if not config.dry_run:
        logger.info("  Indicators accepted / rejected        : {} / {}".format(accepted, rejected))
    if config.ms_check_if_exist_in_sentinel:
        logger.info("  Indicators skipped (already present)  : {}".format(indicator_count_match_sentinel))
    if verify_toids:
        logger.info("  to_ids deletions (deleted/not found)  : {} / {}".format(toids_deleted, toids_not_found))
    if delete_outdated:
        logger.info("  Outdated deletions (deleted/failed)   : {} / {}".format(outdated_deleted, outdated_failed))
    logger.info("============================")


def init_configuration():
    """Check the required settings and set defaults for optional settings that older config.py files lack.
    Returns True when config.py still uses old setting names."""
    config_mapping = {
        "graph_auth": "ms_auth",
        "targetProduct": "ms_target_product",
        "action": "ms_action",
        "passiveOnly": "ms_passiveonly",
        "defaultConfidenceLevel": "default_confidence"
    }

    use_old_config = False
    for old_value in config_mapping:
        if hasattr(config, old_value):
            p = getattr(config, old_value)
            setattr(config, config_mapping[old_value], p)
            use_old_config = True

    if not hasattr(config, "log_file"):
        sys.exit("Exiting. No log file configuration setting found (log_file).")
    if not (hasattr(config, "misp_domain") and hasattr(config, "misp_key") and hasattr(config, "misp_verifycert")):
        sys.exit("Exiting. No MISP authentication configuration setting found (misp_domain, misp_key and misp_verifycert).")
    if not hasattr(config, "ms_auth"):
        sys.exit("Exiting. No Microsoft authentication configuration setting found (ms_auth).")
    if not hasattr(config, "ms_useragent"):
        config.ms_useragent = "MISP-1.0"
    if not hasattr(config, "ms_upload_max_retries"):
        config.ms_upload_max_retries = 5
    if not hasattr(config, "ms_upload_timeout"):
        config.ms_upload_timeout = 120
    if not hasattr(config, "default_confidence"):
        config.default_confidence = 50
    if not hasattr(config, "ms_passiveonly"):
        config.ms_passiveonly = False
    if not hasattr(config, "ms_target_product"):
        config.ms_target_product = "Azure Sentinel"
    if not hasattr(config, "ms_action"):
        config.ms_action = "alert"
    if not hasattr(config, "misp_event_limit_per_page"):
        config.misp_event_limit_per_page = 100
    if not hasattr(config, "days_to_expire_ignore_misp_last_seen"):
        config.days_to_expire_ignore_misp_last_seen = False
    if not hasattr(config, "misp_remove_eventreports"):
        config.misp_remove_eventreports = True
    if not hasattr(config, "sentinel_write_response"):
        config.sentinel_write_response = False
    if not hasattr(config, "write_parsed_eventid"):
        config.write_parsed_eventid = False
    if not hasattr(config, "parsed_indicators_file"):
        config.parsed_indicators_file = "parsed_indicators.txt"
    if not hasattr(config, "misp_flatten_attributes"):
        config.misp_flatten_attributes = True
    if not hasattr(config, "sourcesystem"):
        config.sourcesystem = "MISP"
    if not hasattr(config, "dry_run"):
        config.dry_run = False
    if not hasattr(config, "remove_pipe_from_misp_attribute"):
        config.remove_pipe_from_misp_attribute = True
    if not hasattr(config, "ms_check_if_exist_in_sentinel"):
        config.ms_check_if_exist_in_sentinel = False
    if not hasattr(config, "ms_delete_api_version"):
        config.ms_delete_api_version = "2025-09-01"
    if not hasattr(config, "timeframe_toids_change"):
        config.timeframe_toids_change = "1d"
    if not hasattr(config, "enable_verify_toids_change"):
        config.enable_verify_toids_change = False
    if not hasattr(config, "enable_delete_outdated_indicators"):
        config.enable_delete_outdated_indicators = False
    if not hasattr(config, "misp_decaying_score_as_confidence"):
        config.misp_decaying_score_as_confidence = False
    if not hasattr(config, "misp_decaying_score_threshold"):
        config.misp_decaying_score_threshold = None
    if not hasattr(config, "misp_decaying_model"):
        config.misp_decaying_model = 1
    if not hasattr(config, "days_to_expire_start"):
        config.days_to_expire_start = "current_date"
    config.days_to_expire_start = config.days_to_expire_start.strip().lower()
    if config.days_to_expire_start not in ("current_date", "valid_from"):
        sys.exit("Exiting. days_to_expire_start must be 'current_date' or 'valid_from', got '{}'.".format(config.days_to_expire_start))

    return use_old_config


def _build_logger():
    logger = logging.getLogger("misp2sentinel")
    logger.setLevel(logging.INFO)
    if config.verbose_log:
        logger.setLevel(logging.DEBUG)
    if logger.handlers:
        # The Azure Function calls this on every run; a warm worker reuses the logger of the previous run
        return logger
    ch = logging.FileHandler(config.log_file, mode="a")
    ch.setLevel(logging.INFO)
    if config.verbose_log:
        ch.setLevel(logging.DEBUG)
    formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    ch.setFormatter(formatter)
    logger.addHandler(ch)

    return logger


def write_parsed_indicators(parsed_indicators):
    json_formatted_str = json.dumps(parsed_indicators, indent=4)
    with open(config.parsed_indicators_file, "w") as fp:
        fp.write(json_formatted_str)


##################################################################################
# Entry point: Azure Function
##################################################################################

def push_to_sentinel(tenant, id, secret, workspace, indicators):
    config.ms_auth[TENANT] = tenant
    config.ms_auth[CLIENT_ID] = id
    config.ms_auth[CLIENT_SECRET] = secret
    config.ms_auth[WORKSPACE_ID] = workspace
    logger.info(f"Tenant: {tenant}")
    logger.info(f"Client ID: {id}")
    logger.info(f"Workspace ID: {workspace}")
    logger.info("Client Secret set: {}".format("yes" if secret else "no"))
    sync_to_sentinel(indicators, config.enable_verify_toids_change, config.enable_delete_outdated_indicators,
                     datetime.datetime.now(datetime.timezone.utc))


def _read_range_setting(name, default):
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError("{} must be a positive integer.".format(name)) from exc
    if value < 1:
        raise ValueError("{} must be at least 1.".format(name))
    return value


def _select_tenants():
    """Validate the 'tenants' setting and apply TENANT_START / TENANT_END (1-based, inclusive).
    Returns (selected [(position, tenant)], tenant_count), or (None, 0) in single-tenant mode.
    Raises ValueError on invalid configuration, before anything is fetched from MISP."""
    tenants_env = os.getenv("tenants", "").strip()
    range_requested = any(os.getenv(name, "").strip() for name in ("TENANT_START", "TENANT_END"))

    if not tenants_env:
        if range_requested:
            raise ValueError("TENANT_START and TENANT_END require multi-tenant mode with the 'tenants' environment variable configured.")
        return None, 0

    if tenants_env.startswith('@Microsoft.KeyVault'):
        raise ValueError("Key Vault reference for 'tenants' was not resolved. Check the function app identity and Key Vault access policy.")

    try:
        tenants = json.loads(tenants_env)
    except json.JSONDecodeError as exc:
        raise ValueError("'tenants' must contain a valid JSON array.") from exc

    if not isinstance(tenants, list) or not tenants:
        raise ValueError("'tenants' must be a non-empty JSON array.")

    required_fields = ("tenantId", "id", "secret", "workspaceId")
    for position, item in enumerate(tenants, start=1):
        if not isinstance(item, dict) or any(
            not isinstance(item.get(field), str) or not item[field].strip()
            for field in required_fields
        ):
            raise ValueError("Tenant {} has missing or invalid required fields. Expected keys: {}".format(position, ", ".join(required_fields)))

    tenant_count = len(tenants)
    start = _read_range_setting("TENANT_START", 1)
    end = _read_range_setting("TENANT_END", tenant_count)
    logger.info("Multi-tenant mode: {} tenants configured".format(tenant_count))

    if not (1 <= start <= end <= tenant_count):
        raise ValueError("Invalid tenant range {}-{}. Expected 1 <= start <= end <= {}.".format(start, end, tenant_count))

    # Preserve original positions and ordering.
    selected = list(enumerate(tenants, start=1))[start - 1:end]
    logger.info("Selected tenant range: {}-{} inclusive ({} tenants)".format(start, end, len(selected)))
    for position, item in selected:
        logger.info("Selected tenant {}/{}: tenantId={} workspaceId={}".format(position, tenant_count, item["tenantId"], item["workspaceId"]))

    return selected, tenant_count


def pmain(logger):
    # Validate the tenant selection BEFORE fetching from MISP.
    selected_tenants, tenant_count = _select_tenants()

    # Fetch and parse MISP once, reuse for every selected tenant.
    logger.info("Fetching and parsing data from MISP {}".format(config.misp_domain))
    indicators = collect_misp_indicators()
    logger.info("Received {} indicators from MISP".format(len(indicators)))

    if selected_tenants is None:
        # Single-tenant mode
        push_to_sentinel(config.ms_auth[TENANT], config.ms_auth[CLIENT_ID], config.ms_auth[CLIENT_SECRET],
                         config.ms_auth[WORKSPACE_ID], indicators)
        return

    succeeded = []
    failed = []
    for position, item in selected_tenants:
        logger.info("START tenant {}/{} ({})".format(position, tenant_count, item["tenantId"]))
        try:
            push_to_sentinel(item["tenantId"], item["id"], item["secret"], item["workspaceId"], indicators)
        except (Exception, SystemExit) as exc:
            # RequestManager calls sys.exit() when it cannot get a token: catch it too, so the other tenants still run.
            # The cause is logged where it happens; only the exception type is logged here, not its (possibly sensitive) text.
            failed.append(position)
            logger.error("FAILED tenant {}/{} ({}): {}. Continuing.".format(position, tenant_count, item["tenantId"], type(exc).__name__))
        else:
            succeeded.append(position)
            logger.info("FINISHED tenant {}/{} ({})".format(position, tenant_count, item["tenantId"]))

    logger.info("Tenant run summary: selected={}, succeeded={} {}, failed={} {}".format(
        len(selected_tenants), len(succeeded), succeeded, len(failed), failed))


def main(mytimer: func.TimerRequest) -> None:
    check_for_old_config = init_configuration()

    global logger
    logger = _build_logger()

    utc_timestamp = datetime.datetime.utcnow().replace(
        tzinfo=datetime.timezone.utc).isoformat()

    if mytimer.past_due:
        logger.info('The timer is past due!')

    logger.info("Start MISP2Sentinel")
    if check_for_old_config:
        logger.info("You're using an older configuration setting. Update config.py to the new configuration setting.")
    pmain(logger)
    logger.info("End MISP2Sentinel")
    logger.info('Python timer trigger function ran at %s', utc_timestamp)
