from __future__ import annotations
import asyncio
import json
import re
from typing import Optional
from pathlib import Path
import sqlite3

DB_PATH = Path.home() / ".argus" / "testcases.db"

def _connect():
    from argus.modules.testmanager.manager import _connect as tc_connect
    return tc_connect()

def save_mock_route(method: str, path: str, status: int,
                   response_body: dict, headers: dict = {}, delay_ms: int = 0) -> str:
    import uuid
    conn = _connect()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS mock_routes (
            id           TEXT PRIMARY KEY,
            method       TEXT,
            path         TEXT,
            status       INTEGER,
            response     TEXT,
            headers      TEXT,
            delay_ms     INTEGER DEFAULT 0,
            hit_count    INTEGER DEFAULT 0,
            created_at   TEXT
        )
        INSERT INTO mock_routes (id,method,path,status,response,headers,delay_ms,hit_count,created_at)
        VALUES (?,?,?,?,?,?,?,0,?)
    from aiohttp import web

    routes = list_mock_routes()
    route_map = {(r["method"], r["path"]): r for r in routes}

    async def handle(request):
        method = request.method
        path   = request.path

        key = (method, path)
        if key in route_map:
            route = route_map[key]
        else:
            route = None
            for (m, p), r in route_map.items():
                if m == method and re.match(p.replace("{id}", r"[\w-]+"), path):
                    route = r
                    break

        if not route:
            return web.json_response({"error": "No mock route defined"}, status=404)

        if route.get("delay_ms", 0) > 0:
            await asyncio.sleep(route["delay_ms"] / 1000)

        conn = _connect()
        conn.execute("UPDATE mock_routes SET hit_count=hit_count+1 WHERE id=?", (route["id"],))
        conn.commit()
        conn.close()

        return web.json_response(
            route["response"],
            status=route["status"],
            headers=route.get("headers", {}),
        )

    app = web.Application()
    app.router.add_route("*", "/{path_info:.*}", handle)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    return runner

def get_default_mocks() -> list[dict]:
    return [
        {
            "method": "GET", "path": "/api/health",
            "status": 200,
            "response": {"status": "ok", "timestamp": "2026-01-01T00:00:00Z"},
            "description": "Health check endpoint"
        },
        {
            "method": "POST", "path": "/api/auth/login",
            "status": 200,
            "response": {"token": "mock-jwt-token-123", "user": {"id": 1, "email": "test@example.com"}},
            "description": "Login endpoint — returns mock JWT"
        },
        {
            "method": "GET", "path": "/api/users",
            "status": 200,
            "response": {"users": [{"id": 1, "name": "Test User", "email": "test@example.com"}], "total": 1},
            "description": "Users list"
        },
        {
            "method": "GET", "path": "/api/users/{id}",
            "status": 200,
            "response": {"id": 1, "name": "Test User", "email": "test@example.com"},
            "description": "Single user"
        },
        {
            "method": "POST", "path": "/api/users",
            "status": 201,
            "response": {"id": 2, "name": "New User", "created": True},
            "description": "Create user"
        },
        {
            "method": "GET", "path": "/api/products",
            "status": 200,
            "response": {"products": [], "total": 0},
            "description": "Products list"
        },
    ]
