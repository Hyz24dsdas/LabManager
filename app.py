import argparse
import fcntl
import json
import os
import secrets
import subprocess
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from collect import ROOT, Problem
from state import State


ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}


class Server(ThreadingHTTPServer):
    def __init__(self, port, state):
        super().__init__(("127.0.0.1", port), Handler)
        self.state = state
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.authority}"
        self.token = secrets.token_urlsafe(32)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def respond(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(body)

    def json(self, status, data):
        self.respond(status, json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8"),
                     "application/json; charset=utf-8")

    def allowed_host(self):
        if self.headers.get("Host") != self.server.authority:
            self.json(403, {"error": f"请通过 {self.server.origin} 访问。"})
            return False
        return True

    def do_GET(self):
        if not self.allowed_host():
            return
        url = urlsplit(self.path)
        if url.path in ASSETS:
            filename, kind = ASSETS[url.path]
            self.respond(200, (ROOT / "web" / filename).read_bytes(), kind)
        elif url.path == "/api/session":
            self.json(200, {"token": self.server.token})
        elif url.path == "/api/dashboard":
            try:
                self.json(200, self.server.state.snapshot(fresh=url.query == "fresh=1"))
            except Problem as exc:
                self.json(exc.status, {"error": str(exc)})
        else:
            self.json(404, {"error": "页面不存在。"})

    def do_POST(self):
        if not self.allowed_host():
            return
        if self.headers.get("Origin") != self.server.origin or not secrets.compare_digest(
            self.headers.get("X-LabManager-Token", "").encode("utf-8"), self.server.token.encode("ascii")
        ):
            self.json(403, {"error": "本机页面会话已失效，请重新加载。"})
            return
        actions = {"/api/hosts/prepare": self.server.state.prepare, "/api/hosts": self.server.state.add}
        action = actions.get(self.path)
        if action is None:
            self.json(404, {"error": "页面不存在。"})
            return
        try:
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if self.headers.get_content_type() != "application/json" or not 0 < length <= 4096:
                    raise ValueError()
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError()
            except (ValueError, TimeoutError):
                raise Problem("请求内容无效。") from None
            self.json(201 if self.path == "/api/hosts" else 200, action(data))
        except Problem as exc:
            self.json(exc.status, {"error": str(exc)})
        except OSError:
            self.json(500, {"error": "无法保存主机，请检查本机项目目录的权限。"})


def open_browser(url):
    if "microsoft" in os.uname().release.lower() or os.environ.get("WSL_DISTRO_NAME"):
        commands = [
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             f"Start-Process -ErrorAction Stop '{url}'"],
            ["cmd.exe", "/c", "start", "", url],
        ]
        for command in commands:
            try:
                subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=5, check=True)
                return
            except (OSError, subprocess.SubprocessError):
                continue
    if not webbrowser.open(url):
        print(f"请在浏览器中打开 {url}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="LabManager 本机 GPU 监控")
    parser.add_argument("--port", type=int, default=8765, help="本机端口，默认 8765。")
    parser.add_argument("--no-browser", action="store_true", help="启动时跳过打开浏览器。")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("端口必须介于 1 和 65535。")
    try:
        directory = ROOT / ".labmanager"
        directory.mkdir(mode=0o700, exist_ok=True)
        with (directory / "run.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Problem("这个项目目录中的 LabManager 已在运行。") from None
            with Server(args.port, State()) as server:
                print(f"LabManager 已启动 {server.origin}，按 Ctrl+C 停止。", flush=True)
                if not args.no_browser:
                    threading.Thread(target=open_browser, args=(server.origin,), daemon=True).start()
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
    except (OSError, ValueError, Problem) as exc:
        print(f"LabManager 启动失败：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
