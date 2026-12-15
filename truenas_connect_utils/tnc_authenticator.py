import json
import logging
import time
from typing import Literal

import urllib3
from urllib3.util.retry import Retry

from .exceptions import CallError, UnauthorizedError
from .request import auth_headers
from .urls import get_leca_cleanup_url, get_leca_dns_url


logger = logging.getLogger('truenas_connect')


class TrueNASConnectAuthenticator:

    NAME = 'tn_connect'
    PROPAGATION_DELAY = 20

    def __init__(self, tnc_config: dict, retries: Retry | Literal[False] = False):
        self.tnc_config = tnc_config
        self.retries = retries

    def perform(self, domain, validation_name, validation_content):
        try:
            perform_ret = self._perform(domain, validation_name, validation_content)
        except UnauthorizedError:
            raise
        except Exception as e:
            raise CallError(f'Failed to perform {self.NAME} challenge for {domain!r} domain: {e}')
        else:
            self.wait_for_records_to_propagate(perform_ret)

    def wait_for_records_to_propagate(self, perform_ret):
        time.sleep(self.PROPAGATION_DELAY)

    def cleanup(self, domain, validation_name, validation_content):
        try:
            self._cleanup(domain, validation_name, validation_content)
        except Exception as e:
            raise CallError(f'Failed to cleanup {self.NAME} challenge for {domain!r} domain: {e}')

    def _perform(self, domain, validation_name, validation_content):
        try:
            self._perform_internal(domain, validation_name, validation_content)
        except UnauthorizedError:
            raise
        except Exception as e:
            raise CallError(f'Failed to perform {self.NAME} challenge for {domain!r} domain: {e}')

    def _perform_internal(self, domain, validation_name, validation_content):
        logger.debug(
            'Performing %r challenge for %r domain with %r validation name and %r validation content',
            self.NAME, domain, validation_name, validation_content,
        )
        try:
            response = urllib3.request('POST', get_leca_dns_url(self.tnc_config), body=json.dumps({
                'token': validation_content,
                'hostnames': [domain],  # We should be using validation name here
            }), headers=auth_headers(self.tnc_config), timeout=30, retries=self.retries)
        except urllib3.exceptions.TimeoutError:
            raise CallError(f'Timeout while performing {self.NAME} challenge for {domain!r} domain')

        if response.status == 401:
            raise UnauthorizedError(
                f'TrueNAS Connect rejected the system token while performing {self.NAME} challenge for '
                f'{domain!r} domain'
            )
        if response.status != 201:
            raise CallError(
                f'Failed to perform {self.NAME} challenge for {domain!r} domain with '
                f'{response.status!r} status code: {response.data.decode(errors="replace")}'
            )

        logger.debug('Successfully performed %r challenge for %r domain', self.NAME, domain)

    def _cleanup(self, domain, validation_name, validation_content):
        logger.debug('Cleaning up %r challenge for %r domain', self.NAME, domain)
        try:
            urllib3.request(
                'DELETE', get_leca_cleanup_url(self.tnc_config), headers=auth_headers(self.tnc_config),
                timeout=30, body=json.dumps({
                    'hostnames': [validation_name, f'*.{domain}'],
                    # We would like to pass in domain here as well to remove the wildcard record
                }), retries=self.retries,
            )
        except Exception:
            # We do not make this fatal as it does not matter if we fail to clean-up
            logger.debug('Failed to cleanup %r challenge for %r domain', self.NAME, domain, exc_info=True)
