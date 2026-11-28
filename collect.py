import base64
import csv
import hashlib
import ipaddress
import os
import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
REMOTE_SCRIPT = """export LC_ALL=C
section() {
    printf '\\nLABMANAGER_BEGIN %s\\n' "$1"
    shift
    "$@"
    printf 'LABMANAGER_END %s\\n' "$?"
}
section hostname hostname
section gpu nvidia-smi --query-gpu=index,uuid,name,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits
section processes nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name,used_gpu_memory --format=csv,noheader,nounits
section load cat /proc/loadavg
section ram cat /proc/meminfo
section disk df -l -P -B1 -x tmpfs -x devtmpfs -x squashfs -x overlay
"""


class Problem(Exception):
    def __init__(self, message, status=400, state="error"):
        super().__init__(message)
        self.status = status
        self.state = state


def host_fields(data, password_host=False):
    address = data.get("address", "")
    user = data.get("user", "")
    label = data.get("label", "")
    port = data.get("port", 22)
    if not all(isinstance(value, str) for value in (address, user, label)):
        raise Problem("请检查 IP、用户名和名称。")
    address, user, label = address.strip(), user.strip(), label.strip()
    try:
        if "%" in address:
            raise ValueError()
        address = str(ipaddress.ip_address(address))
    except ValueError:
        if password_host or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", address):
            raise Problem("请输入有效的 IPv4 或 IPv6 地址。")
        address = address.lower()
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,63}", user):
        raise Problem("请输入有效的 SSH 用户名。")
    if type(port) is not int or not 1 <= port <= 65535:
        raise Problem("SSH 端口必须介于 1 和 65535。")
    if len(label) > 80 or any(ord(char) < 32 for char in label):
        raise Problem("主机名称最多 80 个字符。")
    return {"address": address, "user": user, "label": label, "port": port}


def host_id(host):
    return (host["address"], host["port"], host["user"])


def scan_host_key(host, runner=subprocess.run):
    try:
        result = runner(
            ["ssh-keyscan", "-T", "5", "-p", str(host["port"]),
             "-t", "ed25519,ecdsa,rsa", host["address"]],
            capture_output=True, text=True, timeout=8, check=False, stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        raise Problem("获取 SSH 主机指纹超时。", 504, "offline") from None
    except OSError:
        raise Problem("无法运行 ssh-keyscan，请检查本机 OpenSSH。", 500) from None
    keys = {}
    for line in result.stdout.splitlines():
        if line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 3:
            continue
        _, algorithm, encoded = parts
        if algorithm in ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                         "ecdsa-sha2-nistp521", "ssh-rsa"):
            try:
                raw = base64.b64decode(encoded, validate=True)
            except ValueError:
                continue
            if raw:
                keys[algorithm] = (encoded, raw)
    for algorithm in ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                      "ecdsa-sha2-nistp521", "ssh-rsa"):
        if algorithm in keys:
            encoded, raw = keys[algorithm]
            digest = base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
            name = host["address"]
            if host["port"] != 22:
                name = f"[{name}]:{host['port']}"
            return f"{name} {algorithm} {encoded}", algorithm, f"SHA256:{digest}"
    raise Problem("未获取到 SSH 指纹。请检查 IP、端口、网络和远端 SSH 服务。", 502, "offline")


def ssh(host, script, password=None):
    command = [
        "ssh", "-F", "/dev/null", "-T", "-o", "ConnectTimeout=5",
        "-o", "ConnectionAttempts=1", "-o", "ServerAliveInterval=4",
        "-o", "ServerAliveCountMax=2", "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
        "-p", str(host["port"]), "-l", host["user"],
    ]
    env = dict(os.environ, LC_ALL="C")
    try:
        if password is None:
            command += ["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                        "-i", str(Path(host["identity"]).expanduser())]
            result = subprocess.run(command + ["--", host["address"], "sh -s"],
                                    input=script, capture_output=True, timeout=15,
                                    encoding="utf-8", errors="replace", check=False, env=env)
        else:
            with tempfile.NamedTemporaryFile(mode="w", encoding="ascii") as pinned:
                pinned.write(host["host_key"] + "\n")
                pinned.flush()
                key_type = host["host_key"].split()[1]
                algorithms = "rsa-sha2-512,rsa-sha2-256" if key_type == "ssh-rsa" else key_type
                command += [
                    "-o", f"UserKnownHostsFile={pinned.name}", "-o", "GlobalKnownHostsFile=/dev/null",
                    "-o", f"HostKeyAlgorithms={algorithms}", "-o", "PreferredAuthentications=password",
                    "-o", "PubkeyAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                    "-o", "NumberOfPasswordPrompts=1", "-o", "BatchMode=no",
                ]
                read_fd, write_fd = os.pipe()
                try:
                    with os.fdopen(write_fd, "wb") as pipe:
                        pipe.write(password.encode("utf-8") + b"\n")
                    env.update(SSH_ASKPASS=str(ROOT / "askpass.sh"), SSH_ASKPASS_REQUIRE="force",
                               LABMANAGER_PASSWORD_PIPE=f"/proc/{os.getpid()}/fd/{read_fd}")
                    result = subprocess.run(command + ["--", host["address"], "sh -s"],
                                            input=script, capture_output=True, timeout=15,
                                            encoding="utf-8", errors="replace", check=False,
                                            env=env)
                finally:
                    os.close(read_fd)
    except subprocess.TimeoutExpired:
        raise Problem("SSH 超时。请检查实验室网络、VPN 和主机状态。", 504, "offline") from None
    except OSError:
        raise Problem("无法运行 SSH，请检查本机 OpenSSH 或临时文件权限。", 500) from None
    if result.returncode:
        message = result.stderr.lower()
        if "host key verification failed" in message or "remote host identification has changed" in message:
            raise Problem("SSH 主机指纹未受信任或已变化，请向管理员核对。", 502)
        if "permission denied" in message or "sign_and_send_pubkey" in message:
            hint = ("请检查用户名和密码，或确认服务器允许 SSH 密码登录。" if password is not None
                    else "请检查 SSH 用户及远端授权，并确认当前终端的 ssh-agent 已加载密钥。")
            raise Problem("SSH 认证失败。" + hint, 401)
        if any(text in message for text in ("timed out", "connection refused", "no route",
                                             "could not resolve", "network is unreachable",
                                             "connection reset", "connection closed")):
            raise Problem("无法连接 SSH。请检查实验室网络、端口和主机状态。", 502, "offline")
        raise Problem("SSH 连接失败或远端命令未能完成。", 502)
    return result.stdout


def sections(output):
    result = {}
    name = None
    lines = []
    for line in output.splitlines():
        if line.startswith("LABMANAGER_BEGIN "):
            name = line.split(" ", 1)[1]
            lines = []
        elif line.startswith("LABMANAGER_END ") and name:
            result[name] = lines if line == "LABMANAGER_END 0" else None
            name = None
        elif name and line.strip():
            lines.append(line)
    return result


def number(value):
    try:
        return int(value.strip())
    except ValueError:
        return None


def rows(lines, fields):
    if lines is None:
        return None
    data = list(csv.reader(lines, skipinitialspace=True))
    if any(len(row) != len(fields) for row in data):
        return None
    return [dict(zip(fields, row)) for row in data]


def parse(output, settings):
    data = sections(output)
    if not data:
        raise Problem("SSH 已连接，但远端未返回监控数据。", 502)
    warnings = []
    gpus = rows(data.get("gpu"), ("index", "uuid", "name", "utilization",
                                 "memory_used", "memory_total", "temperature"))
    processes = rows(data.get("processes"), ("gpu_uuid", "pid", "name", "memory_used"))
    if not gpus:
        warnings.append("GPU 信息不可用，请检查 NVIDIA 驱动或 nvidia-smi。")
    if processes is None:
        warnings.append("GPU 进程信息不可用。")
    for gpu in gpus or []:
        for key in ("index", "utilization", "memory_used", "memory_total", "temperature"):
            gpu[key] = number(gpu[key])
    for process in processes or []:
        process["pid"] = number(process["pid"])
        process["memory_used"] = number(process["memory_used"])
    idle = bool(gpus) and processes == [] and all(
        gpu["utilization"] is not None and gpu["memory_used"] is not None
        and gpu["utilization"] <= settings["idle_utilization_percent"]
        and gpu["memory_used"] <= settings["idle_memory_mib"] for gpu in gpus
    )
    load_lines = data.get("load") or []
    try:
        load = [float(value) for value in load_lines[0].split()[:3]]
        if len(load) != 3 or any(not 0 <= value < float("inf") for value in load):
            load = None
    except (IndexError, ValueError):
        load = None
    if load is None:
        warnings.append("CPU 负载不可用。")
    ram_values = {}
    for line in data.get("ram") or []:
        match = re.fullmatch(r"(MemTotal|MemAvailable):\s+(\d+)\s+kB", line)
        if match:
            ram_values[match[1]] = int(match[2]) * 1024
    ram = None
    if "MemTotal" in ram_values and "MemAvailable" in ram_values:
        ram = {"total": ram_values["MemTotal"], "available": ram_values["MemAvailable"],
               "used": ram_values["MemTotal"] - ram_values["MemAvailable"]}
    else:
        warnings.append("RAM 信息不可用。")
    disks = []
    for line in (data.get("disk") or [])[1:]:
        match = re.fullmatch(r"(.*?)\s+(\d+)\s+(\d+)\s+(-?\d+)\s+(\d+)%\s+(.+)", line)
        if match:
            device, total, used, available, percent, mount = match.groups()
            percent = int(percent)
            level = "critical" if percent >= settings["disk_critical_percent"] else (
                "warning" if percent >= settings["disk_warning_percent"] else "normal"
            )
            disks.append({"device": device, "total": int(total), "used": int(used),
                          "available": int(available), "percent": percent,
                          "mount": mount, "level": level})
    if not disks:
        warnings.append("本地磁盘信息不可用。")
    hostname = (data.get("hostname") or [""])[0]
    return {"hostname": hostname, "gpus": gpus or [], "processes": processes, "load": load,
            "ram": ram, "disks": disks, "idle": idle, "warnings": warnings}
