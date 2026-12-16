"""Minimal authentication for the multi-user test: the bearer token IS the user name (alice or bob)."""
from langgraph_sdk import Auth

auth = Auth()


@auth.authenticate
async def authenticate(authorization: str | None) -> Auth.types.MinimalUserDict:
    user = (authorization or "").removeprefix("Bearer ").strip()
    if user not in ("alice", "bob"):
        raise Auth.exceptions.HTTPException(status_code=401, detail="unknown user")
    return {"identity": user}
