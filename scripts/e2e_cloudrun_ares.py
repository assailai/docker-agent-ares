"""The stand-in Ares scripts/e2e_cloudrun.sh runs as a Cloud Run service (needs aiohttp).

It answers the agent's control plane and tunnel, records what the agent did, and does on request
what is hard to arrange with the real one: ask for a restart, stop answering, name a release.

    GET  /e2e        what has been seen
    POST /e2e        change how it answers: down, restart, target, scan, reach
Both need the X-E2E-Key header, since the service is reachable from the internet.
"""

import hmac
import json
import os
import struct
import time

from aiohttp import WSMsgType, web

HEADER = struct.Struct(">BQ")
OPEN, OPEN_OK, OPEN_ERR, DATA = 1, 2, 3, 4
KEY = os.environ["E2E_KEY"]

wanted = {"down": False, "restart": False, "target": None, "scan": None, "reach": None}
seen = {"registrations": 0, "starts": [], "last_beat": None, "hosts": None, "scan_error": None, "reached": None}


@web.middleware
async def outage(request, handler):
    if wanted["down"] and request.path != "/e2e":
        return web.json_response({"detail": "e2e outage"}, status=503)
    return await handler(request)


async def register(request):
    body = await request.json()
    seen["registrations"] += 1
    seen["registered_networks"] = body.get("internal_networks")
    if seen["registrations"] > 1:  # the token is single use, as the real one is
        return web.json_response({"detail": "token already used"}, status=401)
    return web.json_response({
        "agent_id": "agt_e2e", "agent_token": "tok_e2e", "name": "cloud-run-e2e",
        "heartbeat_interval_seconds": 10, "poll_interval_seconds": 5,
    })


async def heartbeat(request):
    body = await request.json()
    uptime = body.get("uptime_seconds")
    beat = {"at": int(time.time()), "version": body.get("agent_version"), "uptime": uptime,
            "networks": body.get("detected_networks")}
    if uptime is not None:
        started = beat["at"] - uptime
        # a process start is a new one when it is not a start already on the list
        if not any(abs(started - s["at"]) < 5 for s in seen["starts"]):
            seen["starts"].append({"at": started, "version": beat["version"]})
        seen["last_beat"] = beat
    answer = {"operational_mode": "active", "auto_rescan": True}
    if wanted["reach"]:
        answer |= {"tunnel_required": True, "tunnel_allowed_hosts": [wanted["reach"]["host"]]}
    if wanted["target"] and wanted["target"] != beat["version"]:
        answer |= {"update_pending": True, "latest_version": wanted["target"]}
    if wanted["restart"] and uptime is not None:
        wanted["restart"] = False
        answer["restart_requested"] = True
    return web.json_response(answer)


async def tasks(request):
    cidr, wanted["scan"] = wanted["scan"], None
    todo = [{"id": "t1", "target_network": cidr, "tool_config": {"ports": [22, 8080]}}] if cidr else []
    return web.json_response({"tasks": todo})


async def task_event(request):
    body = await request.json() if request.can_read_body else {}
    if request.match_info["event"] == "complete":
        seen["hosts"] = body.get("discovered_hosts")
    elif request.match_info["event"] == "fail":
        seen["scan_error"] = body
    return web.json_response({})


async def tunnel(request):
    """Fetch wanted["reach"] through the agent, by name, so its own DNS has to answer."""
    ws = web.WebSocketResponse(max_msg_size=0)
    await ws.prepare(request)
    reach, reply = wanted["reach"], b""
    if reach:
        await ws.send_bytes(HEADER.pack(OPEN, 1) + json.dumps(reach).encode())
    async for msg in ws:
        if msg.type is not WSMsgType.BINARY:
            continue
        op, _ = HEADER.unpack_from(msg.data)
        payload = msg.data[HEADER.size:]
        if op == OPEN_OK:
            await ws.send_bytes(HEADER.pack(DATA, 1) + b"GET / HTTP/1.0\r\n\r\n")
        elif op == DATA:  # the reply comes in as many frames as the target wrote it in
            reply += payload
            seen["reached"] = reply.decode("utf-8", "replace")[:500]
            wanted["reach"] = None
        elif op == OPEN_ERR:
            seen["reached"] = "refused: " + payload.decode("utf-8", "replace")[:200]
    return ws


async def e2e(request):
    if not hmac.compare_digest(request.headers.get("X-E2E-Key", ""), KEY):
        return web.json_response({"detail": "no"}, status=403)
    if request.method == "POST":
        wanted.update(await request.json())
    return web.json_response({**seen, "wanted": wanted})


app = web.Application(middlewares=[outage])
app.add_routes([
    web.post("/api/v1/agent/register", register),
    web.post("/api/v1/agent/heartbeat", heartbeat),
    web.get("/api/v1/agent/tasks", tasks),
    web.post("/api/v1/agent/tasks/{id}/{event}", task_event),
    web.get("/api/v1/agent/tunnel", tunnel),
    web.route("*", "/e2e", e2e),
])

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), print=None)
