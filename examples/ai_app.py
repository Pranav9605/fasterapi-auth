"""Run locally with Uvicorn and the OpenAI SDK installed.

Set OPENAI_API_KEY in the environment, then run uvicorn examples.ai_app:app.
The authenticated POST /ask endpoint sends prompts to OpenAI and may incur charges.
"""

from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from openai import APIError, AsyncOpenAI

from fasterapi_auth import Auth

auth = Auth("ai-auth.sqlite3", "http://127.0.0.1:8000", allow_insecure_localhost=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await run_in_threadpool(auth.init_db)
    async with AsyncOpenAI(timeout=20, max_retries=0) as client:
        app.state.openai = client
        yield


app = FastAPI(lifespan=lifespan)
app.include_router(auth.router, prefix="/auth")


@app.post("/ask", dependencies=[Depends(auth.current_user)])
async def ask(request: Request, prompt: Annotated[str, Body(embed=True, min_length=1, max_length=2000)]):
    try:
        response = await request.app.state.openai.responses.create(
            model="gpt-4.1-mini", input=prompt, max_output_tokens=256, store=False
        )
    except APIError:
        raise HTTPException(502, "AI service request failed") from None
    return {"answer": response.output_text}
