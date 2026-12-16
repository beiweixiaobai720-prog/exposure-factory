"""HTTP layer of the Exposure stage-3 service: routing, auth, check order, idempotency.

Check order (spec section 4): token, caller permission, path ids, body, repeated keys,
idempotent repeat, stale_time, then state. One lock serializes every request's state
access; every mutation commits before its response is sent.
"""
from __future__ import annotations

import gc
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import validate as v
from .dashboard import DASHBOARD_HTML
from .store import ApiError, Store, not_found

ID_PATH = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def error_body(status: int, code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message}}


def validation_error(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def _settle_gc():
    """End of every request: collect, then freeze (see serve() for the GC policy).

    Everything older than this request already sits in the permanent generation, so the
    full collection here scans only what this request left alive and reclaims the cyclic
    garbage it produced (planner search closures, handled exceptions). Collecting BEFORE
    freezing matters: garbage that is frozen is unreclaimable until the next unfreeze, and
    a heavy plan leaves enough of it to grow the process by megabytes per request.
    A freeze is refused only while another thread's collection is running Python
    finalizers; that is retried briefly and otherwise skipped (no harm: one request's
    objects simply stay in the normal generations until the next request freezes them).
    """
    gc.collect()
    for _ in range(3):
        try:
            gc.freeze()
            return
        except ValueError:
            time.sleep(0.001)


class Route:
    def __init__(self, kind, endpoint=None, allowed=None, ids=None, validator=None,
                 wants_caller=False):
        self.kind = kind                  # public | dashboard | reset | export | import | read | mutate
        self.endpoint = endpoint
        self.allowed = allowed            # None for public; else {'feed','scanner','ops','team'}
        self.ids = ids or {}
        self.validator = validator
        self.wants_caller = wants_caller  # mutate endpoint takes (body, caller)


class Router:
    """Maps (method, path) to a Route, or None for an unknown route."""

    def __init__(self, store: Store):
        self.store = store

    def resolve(self, method: str, path: str) -> Route | None:
        store = self.store
        if path == "/health" and method == "GET":
            return Route("public", endpoint=lambda: (200, {"status": "ok"}))
        if path == "/dashboard" and method == "GET":
            return Route("dashboard")
        if path == "/_test/reset" and method == "POST":
            return Route("reset")
        if path == "/_test/export" and method == "GET":
            return Route("export")
        if path == "/_test/import" and method == "POST":
            return Route("import")
        if path == "/tokens" and method == "POST":
            return Route("mutate", store.post_token, {"ops"}, validator=v.token_body)
        if path == "/releases" and method == "POST":
            return Route("mutate", store.post_release, {"feed"}, validator=v.release_body)
        if path == "/advisories" and method == "POST":
            return Route("mutate", store.post_advisory, {"feed"}, validator=v.advisory_body)
        if path == "/plans" and method == "POST":
            return Route("mutate", store.post_plan, {"ops"}, validator=v.plan_body)
        if path == "/yanks" and method == "POST":
            return Route("mutate", store.post_yank, {"feed"}, validator=v.yank_body)
        if path == "/freezes" and method == "POST":
            return Route("mutate", store.post_freeze, {"ops", "team"},
                         validator=v.freeze_body, wants_caller=True)
        if path == "/exposures" and method == "GET":
            return Route("read", lambda caller, query: (200, store.list_exposures(caller, query)),
                         {"ops", "team"})
        if path == "/summary" and method == "GET":
            return Route("read", lambda caller, query: (200, store.summary(query)), {"ops"})
        parts = path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "advisories" and method == "GET":
            return Route("read", lambda caller, query: (200, store.get_advisory(parts[1])),
                         {"ops"}, {"advisory_id": parts[1]})
        if len(parts) == 3 and parts[0] == "advisories" and parts[2] == "exploited" \
                and method == "POST":
            return Route("mutate", lambda body: store.post_exploited(parts[1], body),
                         {"feed"}, {"advisory_id": parts[1]}, v.day_body)
        if len(parts) == 2 and parts[0] == "deployments" and method == "GET":
            return Route("read", lambda caller, query: (
                200, store.get_deployment(caller, parts[1], query)), {"ops", "team"},
                {"deployment_id": parts[1]})
        if len(parts) == 3 and parts[0] == "deployments" and method == "POST":
            if parts[2] == "scans":
                return Route("mutate", lambda body: store.post_scan(parts[1], body),
                             {"scanner"}, {"deployment_id": parts[1]}, v.scan_body)
            if parts[2] == "changes":
                return Route("mutate", lambda body: store.post_change(parts[1], body),
                             {"ops"}, {"deployment_id": parts[1]}, v.change_body)
        return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    store: Store = None          # set per server by serve()
    router: Router = None

    def log_message(self, fmt, *args):  # keep stdout quiet
        pass

    def _send(self, status: int, body: dict | None):
        payload = b"" if body is None else json.dumps(body).encode("utf-8")
        self._send_bytes(status, payload,
                         "application/json" if body is not None else None)

    def _send_bytes(self, status: int, payload: bytes, content_type: str | None):
        self.send_response(status)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _read_body(self) -> bytes:
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            count = int(length)
        except ValueError:
            return b""
        if count < 0 or count > 64 * 1024 * 1024:
            return b""
        return self.rfile.read(count)

    def _authenticate(self) -> str:
        header = self.headers.get("Authorization", "")
        parts = header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise ApiError(401, "unauthenticated", "missing or malformed bearer token")
        caller = self.store.caller_for(parts[1].strip())
        if caller is None:
            raise ApiError(401, "unauthenticated", "unknown token")
        return caller

    def _check_path_ids(self, ids: dict, caller: str):
        for kind, value in ids.items():
            if not ID_PATH.fullmatch(value):
                raise not_found(kind)
            if kind == "advisory_id":
                if self.store.advisory_row(value) is None:
                    raise not_found("advisory")
            else:
                row = self.store.deployment_row(value)
                if row is None:
                    raise not_found("deployment")
                team = self.store.team_of(caller)
                if team is not None and row["team_id"] != team:
                    raise not_found("deployment")

    def _query(self) -> dict:
        query = urlsplit(self.path).query
        parsed = parse_qs(query, keep_blank_values=True)
        if any(len(values) != 1 for values in parsed.values()):
            raise validation_error("repeated query parameter")
        return {key: values[0] for key, values in parsed.items()}

    def _mutate(self, route: Route, caller: str, path: str, raw: bytes):
        """Run under store.lock; returns (status, body)."""
        store = self.store
        parsed = v.parse_json(raw)                     # 4. body + repeated keys
        clean = route.validator(parsed)
        key = self.headers.get("Idempotency-Key")      # 5. idempotency key header
        if key is None or not 1 <= len(key) <= 200:
            raise validation_error("Idempotency-Key must be 1 to 200 characters")
        canon = v.canonical(parsed)
        store.begin()
        try:
            record = store.idem_get(caller, key)
            if record is not None:                     # 6. repeat, before stale_time
                if record[0] == path and record[1] == canon:
                    store.commit()
                    return record[2], json.loads(record[3])
                raise ApiError(409, "idempotency_key_reuse",
                               "this key was used with a different request")
            day = clean["day"]
            if day < store.highest_day:                # 7. stale_time
                status, body = 409, error_body(
                    409, "stale_time", "day is below the highest accepted day")
            else:                                      # 8. state
                finalized = None
                if day > store.highest_day:
                    # the current highest day ends here: snapshot its end state before
                    # this mutation applies, checkpoint it only if the mutation succeeds
                    finalized = (store.highest_day, store.snapshot_open_rows())
                try:
                    if route.wants_caller:
                        status, body = route.endpoint(clean, caller)
                    else:
                        status, body = route.endpoint(clean)
                except ApiError as error:
                    status, body = error.status, error.body()
            store.idem_put(caller, key, path, canon, status, body)
            if status in (200, 201):
                if finalized is not None:
                    store.write_checkpoint(*finalized)
                store._set_highest(max(store.highest_day, day))
            store.commit()
        except BaseException:
            store.rollback()
            raise
        return status, body

    def _handle(self, method: str):
        store = self.store
        try:
            path = urlsplit(self.path).path
            public = path == "/health" or path == "/dashboard" or path.startswith("/_test/")
            raw = self._read_body() if method == "POST" else b""
            text = None
            with store.lock:                           # all state access is serialized
                caller = None
                if not public:
                    caller = self._authenticate()      # 1. token
                route = self.router.resolve(method, path)
                if route is None:
                    raise not_found("path")
                if route.allowed is not None:          # 2. caller permission
                    role = "team" if caller.startswith("team:") else caller
                    if role not in route.allowed:
                        raise ApiError(403, "forbidden", "caller may not make this call")
                if route.kind == "public":
                    status, body = route.endpoint()
                elif route.kind == "dashboard":
                    self._send_bytes(200, DASHBOARD_HTML.encode("utf-8"),
                                     "text/html; charset=utf-8")
                    return
                elif route.kind == "reset":
                    store.reset(v.parse_json(raw))
                    gc.unfreeze(); gc.collect()   # release the old world within the 10 s budget
                    status, body = 204, None
                elif route.kind == "export":
                    text = store.export()
                    status, body = 200, None
                elif route.kind == "import":
                    store.import_document(v.parse_json(raw))
                    gc.unfreeze(); gc.collect()   # release the old world within the 10 s budget
                    status, body = 204, None
                else:
                    self._check_path_ids(route.ids, caller)   # 3. path ids
                    if route.kind == "read":
                        status, body = route.endpoint(caller, self._query())
                    else:
                        status, body = self._mutate(route, caller, path, raw)
            if text is not None:
                self._send_bytes(200, text.encode("utf-8"), "application/json")
            else:
                self._send(status, body)
        except v.ValidationError as error:
            self._send(422, error_body(422, "validation_failed", str(error)))
        except ApiError as error:
            self._send(error.status, error.body())
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:                     # never leak a traceback to the client
            sys.stderr.write(f"internal error: {error!r}\n")
            try:
                self._send(500, error_body(500, "internal", "internal error"))
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_GET(self):
        try:
            self._handle("GET")
        finally:
            _settle_gc()

    def do_POST(self):
        try:
            self._handle("POST")
        finally:
            _settle_gc()


def serve(port: int, db_path: str, planner: str = "smart") -> ThreadingHTTPServer:
    # Spec section 2 gives every request 1 s. A generational GC pause grows with the live
    # object graph and can stall an in-flight request past that limit. Two measures keep
    # collections small: collect far less often (raised thresholds, still enabled so nothing
    # leaks permanently), and at the end of every request collect and then freeze the
    # request's survivors into the permanent generation, so any later collection only ever
    # scans the objects created since (_settle_gc). Reset/import unfreeze and run a full
    # collection within their relaxed 10 s budget, releasing state the old world kept.
    gc.set_threshold(50_000, 100, 100)
    store = Store(db_path, planner)
    handler = type("BoundHandler", (Handler,), {"store": store, "router": Router(store)})

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128
        allow_reuse_address = True

    return Server(("0.0.0.0", port), handler)


def main():
    port = int(os.environ.get("PORT", "8080"))
    db_path = os.environ.get("EXPOSURE_DB", "/data/exposure.db")
    planner = os.environ.get("EXPOSURE_PLANNER", "smart")
    server = serve(port, db_path, planner)
    print(f"exposure stage-3 listening on :{port} (db={db_path}, planner={planner})",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
