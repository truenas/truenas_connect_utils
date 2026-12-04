import base64
import json
from typing import Any


def get_account_id_and_system_id(config: dict[str, Any]) -> dict[str, Any] | None:
    jwt_details = config['registration_details'] or {}
    if not all(jwt_details.get(k) for k in ('account_id', 'system_id')):
        return None

    return {
        'account_id': jwt_details['account_id'],
        'system_id': jwt_details['system_id'],
    }


def decode_and_validate_token(token: str) -> dict[str, Any]:
    """Decode a TNC JWT payload without a signature check and verify it contains required fields."""
    try:
        _, payload, _ = token.split('.')
        decoded = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
    except (AttributeError, ValueError) as e:
        raise ValueError(f'Invalid JWT token: {e}')

    if not isinstance(decoded, dict):
        raise ValueError('Invalid JWT token: payload is not a JSON object')
    if diff := {'account_id', 'system_id'} - set(decoded):
        raise ValueError(f'JWT token does not contain required fields: {diff}')
    return decoded
