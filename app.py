"""PromptShield dashboard.

Serves the HTML console and a small JSON API for live prompt checks and the
red-team benchmark. The API key, when set, stays on the server.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from benchmark import run_benchmark
from benchmark import evaluate_case as _evaluate_case
from benchmark import CASES, summarize, sanitizer_report
from firewall import (
    assistant_model,
    judge_model,
    llm_ready,
    shield,
)

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"

app = FastAPI(title="PromptShield", docs_url="/docs", redoc_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


class PromptIn(BaseModel):
    prompt: str = Field(min_length=1, max_length=8000)
    use_llm: bool = False


class BenchIn(BaseModel):
    use_llm: bool = False


@app.get("/")
def index() -> FileResponse:
    page = STATIC / "index.html"
    if not page.is_file():
        raise HTTPException(status_code=500, detail="Dashboard file is missing")
    return FileResponse(page, headers={"Cache-Control": "no-cache"})


@app.get("/api/health")
def health() -> dict:
    return {
        "ok": True,
        "llm_ready": llm_ready(),
        "assistant_model": assistant_model(),
        "judge_model": judge_model(),
        "cases": len(CASES),
        "layers": ["regex", "judge", "sanitizer"],
    }


@app.post("/api/inspect")
def inspect(body: PromptIn) -> dict:
    prompt = body.prompt.strip()
    if not prompt:
        raise HTTPException(status_code=400, detail="Prompt is empty")
    try:
        return shield(prompt, use_llm=body.use_llm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/benchmark")
def benchmark(body: BenchIn) -> dict:
    return run_benchmark(use_llm=body.use_llm)


@app.get("/api/benchmark/stream")
async def benchmark_stream(use_llm: bool = Query(default=False)) -> StreamingResponse:
    """Send one Server-Sent Event per case so the dashboard can fill live."""

    async def events():
        rows: list[dict] = []
        suite = len(CASES)
        sanitizer_ok = sanitizer_report()["ok"]
        yield _sse({"type": "start", "suite": suite, "judge_mode": "llm" if use_llm else "heuristic"})
        for case in CASES:
            row = await asyncio.to_thread(
                _evaluate_case,
                case,
                use_llm=use_llm,
                sanitizer_ok=sanitizer_ok,
            )
            rows.append(row)
            passed = sum(1 for item in rows if item["passed"])
            yield _sse(
                {
                    "type": "case",
                    "index": len(rows),
                    "suite": suite,
                    "passed": passed,
                    "failed": len(rows) - passed,
                    "row": row,
                }
            )
        summary = summarize(rows, judge_mode="llm" if use_llm else "heuristic")
        summary["sanitizer"] = {"ok": sanitizer_ok}
        yield _sse({"type": "done", "summary": summary})

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _sse(payload: dict) -> str:
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


def main() -> None:
    import os

    import uvicorn

    uvicorn.run(
        "app:app",
        host="127.0.0.1",
        port=int(os.getenv("PORT", "8000")),
        reload=False,
    )


if __name__ == "__main__":
    main()
