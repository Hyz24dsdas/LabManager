import base64
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from collect import REMOTE_SCRIPT, ROOT, Problem, host_fields, host_id, parse, scan_host_key, ssh


DEFAULTS = {
    "idle_utilization_percent": 5,
    "idle_memory_mib": 512,
    "disk_warning_percent": 90,
    "disk_critical_percent": 95,
}


def load_json(path, default):
    try:
        with path.open(encoding="utf-8") as source:
            return json.load(source)
    except FileNotFoundError:
        return default


def dpapi(value, protect):
    mode = "Protect" if protect else "Unprotect"
    code = f"""$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$bytes = [Convert]::FromBase64String([Console]::ReadLine())
$sealed = [System.Security.Cryptography.ProtectedData]::{mode}(
    $bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Write([Convert]::ToBase64String($sealed))
"""
    encoded_command = base64.b64encode(code.encode("utf-16le")).decode("ascii")
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
             "-EncodedCommand", encoded_command],
            input=base64.b64encode(value) + b"\n", capture_output=True, timeout=12, check=True,
        )
        return base64.b64decode(result.stdout.strip(), validate=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Problem("无法使用 Windows 凭据保护。请在同一个 Windows 用户的 WSL 中启动。", 500) from None


class State:
    def __init__(self, root=ROOT, vault=dpapi, connect=ssh, scan=scan_host_key):
        self.directory = root / ".labmanager"
        self.saved_path = self.directory / "hosts.json"
        config = load_json(root / "hosts.local.json", {})
        if not isinstance(config, dict) or not isinstance(config.get("hosts", []), list):
            raise ValueError("hosts.local.json 必须是包含 hosts 数组的 JSON 对象。")
        self.settings = {key: config.get(key, value) for key, value in DEFAULTS.items()}
        for key, value in self.settings.items():
            maximum = 1048576 if key == "idle_memory_mib" else 100
            if type(value) is not int or not 0 <= value <= maximum:
                raise ValueError(f"配置值无效：{key}")
        if self.settings["disk_warning_percent"] >= self.settings["disk_critical_percent"]:
            raise ValueError("磁盘预警阈值必须低于严重阈值。")
        self.configured = []
        for item in config.get("hosts", []):
            if not isinstance(item, dict):
                raise ValueError("每台主机必须是一个 JSON 对象。")
            host = host_fields(item)
            identity = item.get("identity", "~/.ssh/id_ed25519_lab")
            if not isinstance(identity, str) or not identity.strip():
                raise ValueError("identity 必须是有效的密钥文件路径。")
            host["identity"] = identity
            self.configured.append(host)
        self.saved = load_json(self.saved_path, [])
        if not isinstance(self.saved, list) or any(
            not isinstance(item, dict) or not all(
                isinstance(item.get(key), kind) for key, kind in (
                    ("address", str), ("user", str), ("label", str), ("port", int),
                    ("host_key", str), ("sealed", str),
                )
            ) for item in self.saved
        ):
            raise ValueError("本机保存的主机列表格式无效。")
        ids = [host_id(host) for host in self.configured + self.saved]
        if len(set(ids)) != len(ids):
            raise ValueError("主机列表中有重复的 IP、端口和用户名组合。")
        self.vault = vault
        self.connect = connect
        self.scan = scan
        self.lock = threading.Lock()
        self.collect_lock = threading.Lock()
        self.pending = {}
        self.cached = None
        self.revision = 0

    def prepare(self, data):
        host = host_fields(data, password_host=True)
        with self.lock:
            self.check_duplicate(host)
        host["host_key"], algorithm, fingerprint = self.scan(host)
        with self.lock:
            self.clear_pending()
            if len(self.pending) >= 100:
                raise Problem("待确认的指纹过多，请稍后再试。", 429)
            challenge = secrets.token_urlsafe(24)
            self.pending[challenge] = (time.monotonic() + 300, host)
        return {"challenge": challenge, "algorithm": algorithm, "fingerprint": fingerprint}

    def clear_pending(self):
        now = time.monotonic()
        self.pending = {key: value for key, value in self.pending.items() if value[0] > now}

    def check_duplicate(self, host):
        if any(host_id(item) == host_id(host) for item in self.configured + self.saved):
            raise Problem("列表已包含同一 IP、端口和用户名的主机。", 409)

    def add(self, data):
        challenge = data.get("challenge")
        password = data.get("password")
        if data.get("confirmed") is not True or not isinstance(challenge, str):
            raise Problem("请确认 SSH 主机指纹。")
        try:
            password_bytes = password.encode("utf-8") if isinstance(password, str) else b""
        except UnicodeError:
            password_bytes = b""
        if not 1 <= len(password_bytes) <= 512 or any(char in password for char in "\r\n\0"):
            raise Problem("请输入 SSH 密码（最多 512 字节，且为单行）。")
        with self.lock:
            self.clear_pending()
            if challenge not in self.pending:
                raise Problem("指纹确认已过期，请重新获取。", 410)
            _, host = self.pending[challenge]
            self.check_duplicate(host)
        if "LABMANAGER_LOGIN_OK" not in self.connect(
            host, "printf 'LABMANAGER_LOGIN_OK\\n'\n", password
        ).splitlines():
            raise Problem("SSH 已连接，但远端无法运行监控命令。", 502)
        sealed = base64.b64encode(self.vault(password_bytes, True)).decode("ascii")
        with self.lock:
            self.check_duplicate(host)
            new_list = [*self.saved, {**host, "sealed": sealed}]
            self.persist(new_list)
            self.saved = new_list
            self.pending.pop(challenge, None)
            self.revision += 1
        return {"address": host["address"], "label": host["label"]}

    def persist(self, hosts):
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.directory.chmod(0o700)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                                             dir=self.directory) as sink:
                temporary = sink.name
                json.dump(hosts, sink, ensure_ascii=False, indent=2)
                sink.write("\n")
                sink.flush()
                os.fsync(sink.fileno())
            os.replace(temporary, self.saved_path)
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

    def collect_one(self, host):
        record = {key: host[key] for key in ("address", "user", "port", "label")}
        try:
            password = None
            if "sealed" in host:
                encrypted = base64.b64decode(host["sealed"], validate=True)
                password = self.vault(encrypted, False).decode("utf-8")
            record.update(parse(self.connect(host, REMOTE_SCRIPT, password), self.settings))
            record["state"] = "partial" if record["warnings"] else "online"
        except Problem as exc:
            record.update(state=exc.state, error=str(exc))
        except (ValueError, OSError):
            record.update(state="error", error="无法读取本机保存的凭据或采集数据。")
        return record

    def snapshot(self, fresh=False):
        requested = time.monotonic()
        with self.collect_lock:
            with self.lock:
                revision = self.revision
                hosts = self.configured + self.saved
                cache = self.cached
            if cache and cache[0] == revision and (cache[1] >= requested or
                    (not fresh and requested - cache[1] < 2)):
                return cache[2]
            with ThreadPoolExecutor(max_workers=8) as workers:
                records = list(workers.map(self.collect_one, hosts))
            state = {"hosts": records, "settings": self.settings,
                     "updated": datetime.now(timezone.utc).isoformat()}
            self.cached = revision, time.monotonic(), state
            return state
