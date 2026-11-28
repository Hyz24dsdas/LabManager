import base64
import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path

from app import Server
from collect import ROOT, Problem, host_fields, parse, scan_host_key
from state import DEFAULTS, State, dpapi


def section(name, text, status=0):
    return f"LABMANAGER_BEGIN {name}\n{text}\nLABMANAGER_END {status}\n"


GPU = "0, GPU-one, NVIDIA RTX 4090, 0, 410, 24564, 40"
BUSY_GPU = "1, GPU-two, NVIDIA RTX 5090 D, 12, 1460, 32607, 54"
PROCESS = "GPU-one, 1324, /env/bin/python, 205"


def sample(gpu=GPU, processes="", process_status=0):
    return (
        section("hostname", "test-node") + section("gpu", gpu)
        + section("processes", processes, process_status)
        + section("load", "0.21 0.33 0.41 2/233 1222")
        + section("ram", "MemTotal: 1048576 kB\nMemAvailable: 786432 kB")
        + section("disk", "Filesystem 1-blocks Used Available Capacity Mounted on\n"
                  "/dev/sda 1000 920 80 92% /\n/dev/sdb 1000 981 19 98% /scratch space")
    )


class CollectTest(unittest.TestCase):
    def test_idle_memory_disk_and_load(self):
        host = parse(sample(), DEFAULTS)
        self.assertTrue(host["idle"])
        self.assertEqual(host["load"], [0.21, 0.33, 0.41])
        self.assertEqual(host["ram"]["used"], 268435456)
        self.assertEqual([disk["level"] for disk in host["disks"]], ["warning", "critical"])
        self.assertEqual(host["disks"][1]["mount"], "/scratch space")

    def test_idle_requires_all_gpus_and_confirmed_process_data(self):
        for fixture in (sample(GPU + "\n" + BUSY_GPU), sample(processes=PROCESS),
                        sample(process_status=1), sample(gpu=GPU.replace(", 0,", ", N/A,"))):
            with self.subTest(fixture=fixture):
                self.assertFalse(parse(fixture, DEFAULTS)["idle"])
        self.assertIsNone(parse(sample(process_status=1), DEFAULTS)["processes"])
        self.assertEqual(parse(sample(processes=PROCESS), DEFAULTS)["processes"][0]["pid"], 1324)

    def test_validate_input_and_pin_ipv6_nonstandard_port(self):
        with self.assertRaises(Problem):
            host_fields({"address": "-oProxyCommand=a", "user": "labuser"}, password_host=True)
        host = host_fields({"address": "2001:0db8::3", "user": "labuser", "port": 2222}, True)

        def fake_scan(command, **kwargs):
            self.assertEqual(command[-1], "2001:db8::3")
            return subprocess.CompletedProcess(command, 0, "ignored ssh-ed25519 YWJj\n", "")

        pin, algorithm, fingerprint = scan_host_key(host, fake_scan)
        self.assertEqual(pin, "[2001:db8::3]:2222 ssh-ed25519 YWJj")
        self.assertEqual(algorithm, "ssh-ed25519")
        self.assertEqual(fingerprint, "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0")

    @unittest.skipUnless(os.name == "posix", "requires the Linux /proc pipe")
    def test_askpass_consumes_password_from_parent_pipe(self):
        read_fd, write_fd = os.pipe()
        try:
            with os.fdopen(write_fd, "wb") as pipe:
                pipe.write(" Päss word \\ \n".encode())
            child = subprocess.run(
                ["bash", str(ROOT / "askpass.sh"), "user's password: "],
                env=dict(os.environ, LABMANAGER_PASSWORD_PIPE=f"/proc/{os.getpid()}/fd/{read_fd}"),
                capture_output=True, check=True, timeout=2,
            )
            self.assertEqual(child.stdout, " Päss word \\ \n".encode())
        finally:
            os.close(read_fd)


class StateTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.calls = []
        self.password = "a test password 测试"
        self.host = {"address": "192.0.2.10", "user": "labuser", "port": 22, "label": "节点"}

    def start(self):
        def fake_vault(value, protect):
            if protect:
                self.assertEqual(value, self.password.encode())
                return b"opaque mock"
            self.assertEqual(value, b"opaque mock")
            return self.password.encode()

        def fake_connect(host, script, password):
            self.calls.append(host["address"])
            if host["address"] == "192.0.2.11":
                raise Problem("offline test", 504, "offline")
            if password != self.password:
                raise Problem("auth test", 401)
            if "LOGIN_OK" in script:
                return "LABMANAGER_LOGIN_OK\n"
            return sample()

        def fake_scan(host):
            return f"{host['address']} ssh-ed25519 YWJj", "ssh-ed25519", "SHA256:test"

        return State(self.root, fake_vault, fake_connect, fake_scan)

    def test_add_only_after_success_and_survives_restart(self):
        state = self.start()
        self.assertEqual(state.snapshot()["hosts"], [])
        challenge = state.prepare(self.host)["challenge"]
        with self.assertRaises(Problem):
            state.add({"challenge": challenge, "confirmed": False, "password": self.password})
        with self.assertRaises(Problem):
            state.add({"challenge": challenge, "confirmed": True, "password": "incorrect"})
        self.assertFalse(state.saved_path.exists())
        state.add({"challenge": challenge, "confirmed": True, "password": self.password})
        self.assertEqual(state.snapshot()["hosts"][0]["state"], "online")
        self.assertNotIn(self.password, state.saved_path.read_text(encoding="utf-8"))
        self.assertEqual(state.saved_path.stat().st_mode & 0o777, 0o600)
        restarted = self.start()
        record = restarted.snapshot()["hosts"][0]
        self.assertEqual(record["address"], self.host["address"])
        self.assertNotIn("sealed", record)
        self.assertNotIn("host_key", record)
        with self.assertRaises(Problem) as duplicate:
            restarted.prepare(self.host)
        self.assertEqual(duplicate.exception.status, 409)

    def test_http_serves_dashboard_and_checks_post_origin(self):
        server = Server(0, self.start())
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

        def call(method, url, body=None, **headers):
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                conn.request(method, url, body, headers)
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()

        self.assertEqual(call("GET", "/")[0], 200)
        self.assertEqual(call("GET", "/api/dashboard", Host="foreign.test")[0], 403)
        _, session = call("GET", "/api/session")
        auth = {"Origin": server.origin, "X-LabManager-Token": json.loads(session)["token"],
                "Content-Type": "application/json"}
        route = "/api/hosts/prepare"
        payload = json.dumps(self.host)
        self.assertEqual(call("POST", route, payload, **{**auth, "Origin": "http://foreign.test"})[0], 403)
        status, body = call("POST", route, payload, **auth)
        self.assertEqual(status, 200)
        status, _ = call("POST", "/api/hosts", json.dumps({
            "challenge": json.loads(body)["challenge"], "password": self.password, "confirmed": True,
        }), **auth)
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(call("GET", "/api/dashboard")[1])["hosts"][0]["state"], "online")

    def test_offline_host_does_not_block_available_records(self):
        self.root.joinpath("hosts.local.json").write_text(json.dumps({"hosts": [
            {"address": "192.0.2.11", "user": "a"}, {"address": "192.0.2.12", "user": "b"},
        ]}), encoding="utf-8")
        state = self.start()
        records = state.snapshot()["hosts"]
        self.assertEqual([record["state"] for record in records], ["offline", "error"])
        self.assertCountEqual(self.calls, ["192.0.2.11", "192.0.2.12"])

    @unittest.skipUnless(os.environ.get("LABMANAGER_TEST_DPAPI") == "1", "opt-in Windows interop check")
    def test_real_windows_dpapi(self):
        sealed = dpapi(self.password.encode(), True)
        self.assertNotIn(self.password.encode(), sealed)
        self.assertEqual(dpapi(sealed, False).decode(), self.password)


if __name__ == "__main__":
    unittest.main()
