class AnomalyError(Exception):
    """A clean error that the API turns into {code, message}."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message