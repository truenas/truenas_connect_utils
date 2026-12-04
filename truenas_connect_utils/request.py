import asyncio
from typing import Any, Literal

import requests
from truenas_api_client import json


Mode = Literal['get', 'post', 'put', 'delete', 'patch', 'head']


def auth_headers(config: dict[str, Any]) -> dict[str, str]:
    return {'Authorization': f'Bearer {config["jwt_token"]}'}


async def call(
    endpoint: str, mode: Mode, *, options: dict[str, Any] | None = None, payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None, json_response: bool = True, get_response: bool = True,
    tnc_config: dict[str, Any] | None = None, include_auth: bool = False,
) -> dict[str, Any]:
    options = options or {}
    timeout = options.get('timeout', 55)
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
            # The asyncio timeout does not stop the worker thread. The requests timeout stops it.
            req = await asyncio.to_thread(
                requests.request, mode, endpoint,
                data=json.dumps(payload) if payload is not None else payload,
                headers=headers,
                timeout=timeout,
            )
            # requests reads the full body before it returns. A timeout or a disconnect during the
            # body read gives an exception, so status_code stays None and callers see a transport
            # failure (RETRY). Callers must not see a 2xx with an empty body, because that is
            # TERMINAL "token missing". Do not set stream=True here.
            status = req.status_code
            resp_headers = {k.title(): v for k, v in req.headers.items()}
            body: Any = {}
            parse_error: str | None = None
            if get_response:
                if json_response:
                    try:
                        body = req.json()
                    except ValueError:
                        content_type = req.headers.get('Content-Type', '<missing>')
                        parse_error = (
                            f'expected JSON, got Content-Type {content_type!r}, body={req.text[:500]!r}'
                        )
                        body = {}
                else:
                    body = req.text
            response['status_code'] = status
            response['headers'] = resp_headers
            response['response'] = body
            if status >= 400:
                detail = parse_error if parse_error is not None else repr(body)
                response['error'] = f'HTTP {status}: {detail}'
            elif parse_error is not None:
                response['error'] = f'HTTP {status}: {parse_error}'
    except (asyncio.TimeoutError, requests.Timeout):
        response['error'] = f'Unable to connect with TNC in {timeout} seconds.'
    except requests.ConnectionError as e:
        response['error'] = f'Failed to connect to TNC: {e}'
    return response
