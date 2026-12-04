import base64
import json

import pytest

from truenas_connect_utils.config import decode_and_validate_token


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def make_token(payload) -> str:
    return '.'.join([b64(b'{"alg":"HS256","typ":"JWT"}'), b64(json.dumps(payload).encode()), 'sig'])


def test_valid_token():
    payload = {'account_id': 'a1', 'system_id': 's1', 'exp': 1}
    assert decode_and_validate_token(make_token(payload)) == payload


def test_missing_fields():
    with pytest.raises(ValueError, match='does not contain required fields'):
        decode_and_validate_token(make_token({'account_id': 'a1'}))


@pytest.mark.parametrize('token', [
    None,
    'not-a-token',
    'a.b.c.d',
    'a.!!!.c',
    f'a.{b64(b"not json")}.c',
    make_token(['account_id', 'system_id']),
])
def test_invalid_token(token):
    with pytest.raises(ValueError, match='Invalid JWT token'):
        decode_and_validate_token(token)
