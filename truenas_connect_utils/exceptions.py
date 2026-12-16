import errno
from typing import Any


def get_errname(code: int) -> str:
    return errno.errorcode.get(code, 'EUNKNOWN')


class CallError(Exception):
    def __init__(self, errmsg: str, errno: int = errno.EFAULT, extra: Any = None) -> None:
        self.errmsg = errmsg
        self.errno = errno
        self.extra = extra

    def __str__(self) -> str:
        errname = get_errname(self.errno)
        return f'[{errname}] {self.errmsg}'


class UnauthorizedError(CallError):
    """TrueNAS Connect answered 401: it no longer recognises this system's token.
    `response` is the parsed error body, when there was one.
    """

    def __init__(self, errmsg, response=None):
        super().__init__(errmsg, errno.EACCES)
        self.response = response or {}
