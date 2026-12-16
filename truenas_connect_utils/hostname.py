import logging
from typing import Any, Literal

from urllib3.util.retry import Retry

from .config import get_account_id_and_system_id
from .exceptions import CallError
from .request import call
from .urls import get_hostname_url, get_account_service_url


logger = logging.getLogger('truenas_connect')


def get_base_domain_from_hostnames(hostname_details: dict[str, Any]) -> str | None:
    for domain in hostname_details:
        if len(domain.rsplit('.', maxsplit=4)) == 5:
            return domain.split('.', maxsplit=1)[-1]

    return None


def hostname_config_error(error: str) -> dict[str, Any]:
    return {
        'error': error,
        'tnc_configured': False,
        'hostname_details': {},
        'base_domain': None,
        'hostname_configured': False,
    }


async def hostname_config(tnc_config: dict[str, Any], retries: Retry | Literal[False] = False) -> dict[str, Any]:
    creds = get_account_id_and_system_id(tnc_config)
    if not tnc_config['enabled'] or creds is None:
        return hostname_config_error('TrueNAS Connect is not enabled or not configured properly')

    resp = (await call(
        get_hostname_url(tnc_config).format(**creds), 'get', tnc_config=tnc_config, include_auth=True,
        retries=retries,
    )) | {'base_domain': None}
    resp['hostname_details'] = resp.pop('response')
    resp['base_domain'] = get_base_domain_from_hostnames(resp['hostname_details'])

    return resp | {
        'tnc_configured': True,
        'hostname_configured': bool(resp['hostname_details']),
    }


async def register_update_ips(
    tnc_config: dict[str, Any], ips: list[str], create_wildcard: bool, retries: Retry | Literal[False] = False,
) -> dict[str, Any]:
    """
    Register or update the IPs of the system's hostnames with TrueNAS Connect.

    Returns:
        dict: Response from TNC API with 'error', 'response', and 'status_code' keys
    """
    logger.debug(
        'Updating TNC hostname configuration with %r ips and with create_wildcard %r value',
        ','.join(ips), create_wildcard
    )
    creds = get_account_id_and_system_id(tnc_config)
    if not tnc_config['enabled'] or creds is None:
        raise CallError('TrueNAS Connect is not enabled or not configured properly')

    return await call(
        get_hostname_url(tnc_config).format(**creds), 'put', payload={'ips': ips, 'create_wildcards': create_wildcard},
        tnc_config=tnc_config, include_auth=True, retries=retries,
    )


async def register_system_config(
    tnc_config: dict[str, Any], websocket_port: int, retries: Retry | Literal[False] = False,
) -> dict[str, Any]:
    """
    Register or update system configuration including websocket port with TrueNAS Connect.

    Args:
        tnc_config: TrueNAS Connect configuration dictionary
        websocket_port: The HTTPS port that should be used for websocket connections

    Returns:
        dict: Response from TNC API with 'error', 'response', and 'status_code' keys
    """
    logger.debug('Registering system configuration with TNC using websocket port %d', websocket_port)

    creds = get_account_id_and_system_id(tnc_config)
    if not tnc_config['enabled'] or creds is None:
        raise CallError('TrueNAS Connect is not enabled or not configured properly')

    return await call(
        get_account_service_url(tnc_config).format(**creds),
        'put',
        payload={'port': websocket_port},
        tnc_config=tnc_config,
        include_auth=True,
        retries=retries,
    )
