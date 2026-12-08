import jwt
from functools import wraps
from flask import request, abort, g

with open("/etc/app/jwt_public.pem") as fh:
    PUBLIC_KEY = fh.read()


def require_role(role):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                abort(401)
            token = auth[7:]
            header = jwt.get_unverified_header(token)
            try:
                claims = jwt.decode(token, PUBLIC_KEY, algorithms=[header["alg"]])
            except jwt.PyJWTError:
                abort(401)
            if role not in claims.get("roles", []):
                abort(403)
            g.user_id = claims["sub"]
            return view(*args, **kwargs)
        return wrapper
    return decorator
