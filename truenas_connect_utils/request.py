import asyncio
from typing import Any, Literal

import urllib3
from truenas_api_client import json
from urllib3.util.retry import Retry

from .exceptions import UnauthorizedError


def auth_headers(config: dict) -> dict:
    return {'Authorization': f'Bearer {config["jwt_token"]}'}


async def call(
    endpoint: str, mode: str, *, options: dict | None = None, payload: dict | None = None,
    headers: dict | None = None, json_response: bool = True, get_response: bool = True,
    tnc_config: dict | None = None, include_auth: bool = False, retries: Retry | Literal[False] = False,
) -> dict[str, Any]:
    if retries is not False and retries.raise_on_status:
        raise ValueError('retries must set raise_on_status=False')

    options = options or {}
    timeout = options.get('timeout', 55)
    if retries is False:
        attempt_timeout = timeout
    else:
        attempt_timeout = urllib3.Timeout(connect=5, read=10)
    response: dict[str, Any] = {
        'error': None,
        'response': {},
        'status_code': None,
        'headers': {},
    }
    headers = headers or {}
    if payload is not None and (not headers or 'Content-Type' not in headers):
        headers = headers or {}
        headers['Content-Type'] = 'application/json'

    if include_auth:
        if not tnc_config:
            raise ValueError('tnc_config is required when include_auth is set')

        headers |= auth_headers(tnc_config)

    try:
        async with asyncio.timeout(timeout):
            # The asyncio timeout does not stop the worker thread. The urllib3 timeout stops it.
            req = await asyncio.to_thread(
                urllib3.request, mode.upper(), endpoint,
                body=json.dumps(payload) if payload is not None else None,
                headers=headers,
                timeout=attempt_timeout,
                retries=retries,
            )
        # urllib3 reads the full body before it returns. A timeout or a disconnect during the
        # body read gives an exception, so status_code stays None and callers see a transport
        # failure (RETRY). Callers must not see a 2xx with an empty body, because that is
        # TERMINAL "token missing". Do not set preload_content=False here.
        status = req.status
        resp_headers = {k.title(): v for k, v in req.headers.items()}
        body: Any = {}
        parse_error: str | None = None
        if get_response:
            if json_response:
                try:
                    body = req.json()
                except ValueError:
                    content_type = req.headers.get('Content-Type', '<missing>')
                    text = req.data.decode(errors='replace')
                    parse_error = f'expected JSON, got Content-Type {content_type!r}, body={text[:500]!r}'
                    body = {}
            else:
                body = req.data.decode(errors='replace')
        response['status_code'] = status
        response['headers'] = resp_headers
        response['response'] = body
        if status == 401:
            raise UnauthorizedError(f'HTTP 401: {parse_error if parse_error is not None else body!r}', body)
        if status >= 400:
            detail = parse_error if parse_error is not None else repr(body)
            response['error'] = f'HTTP {status}: {detail}'
        elif parse_error is not None:
            response['error'] = f'HTTP {status}: {parse_error}'
    except urllib3.exceptions.NewConnectionError as e:
        response['error'] = f'Failed to connect to TNC: {e}'
    except urllib3.exceptions.MaxRetryError as e:
        if isinstance(e.reason, urllib3.exceptions.NewConnectionError):
            response['error'] = f'Failed to connect to TNC: {e.reason}'
        elif isinstance(e.reason, urllib3.exceptions.TimeoutError):
            response['error'] = f'Unable to connect with TNC in {timeout} seconds.'
        else:
            response['error'] = f'Failed to connect to TNC: {e.reason}'
    except (asyncio.TimeoutError, urllib3.exceptions.TimeoutError):
        response['error'] = f'Unable to connect with TNC in {timeout} seconds.'
    except urllib3.exceptions.HTTPError as e:
        response['error'] = f'Failed to connect to TNC: {e}'
    return response
