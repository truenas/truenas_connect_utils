import errno


def get_errname(code):
    return errno.errorcode.get(code, 'EUNKNOWN')


class CallError(Exception):
    def __init__(self, errmsg, errno=errno.EFAULT, extra=None):
        self.errmsg = errmsg
        self.errno = errno
        self.extra = extra

    def __str__(self):
        errname = get_errname(self.errno)
        return f'[{errname}] {self.errmsg}'


class UnauthorizedError(CallError):
    """TrueNAS Connect answered 401: it no longer recognises this system's token.
    `response` is the parsed error body, when there was one.
    """

    def __init__(self, errmsg, response=None):
        super().__init__(errmsg, errno.EACCES)
        self.response = response or {}
