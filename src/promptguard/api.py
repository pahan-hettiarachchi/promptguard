"""HTTP API. Logs decisions only, never the scanned text."""

import logging
import os
import secrets
from dataclasses import asdict

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .firewall import scan_input, scan_output

MAX_CHARS = 20_000
log = logging.getLogger("promptguard")
app = FastAPI(title="PromptGuard", version="0.1.0")


def require_key(x_api_key: str = Header(default="")) -> None:
    expected = os.getenv("PROMPTGUARD_API_KEY", "")
    if not expected:
        raise HTTPException(503, "PROMPTGUARD_API_KEY is not set")
    if not secrets.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(401, "invalid API key")


class InputRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=MAX_CHARS)


class OutputRequest(BaseModel):
    response: str = Field(min_length=1, max_length=MAX_CHARS)
    canary: str | None = Field(default=None, min_length=8, max_length=128)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/scan/input", dependencies=[Depends(require_key)])
def input_endpoint(body: InputRequest) -> dict:
    result = scan_input(body.prompt)
    log.info("input action=%s score=%s findings=%s", result.action, result.score, result.findings)
    return asdict(result)


@app.post("/v1/scan/output", dependencies=[Depends(require_key)])
def output_endpoint(body: OutputRequest) -> dict:
    result = scan_output(body.response, body.canary)
    log.info("output action=%s findings=%s", result.action, result.findings)
    return asdict(result)
