# LabManager

运行在 WSL 的本机 GPU 监控网页。通过 SSH 并发读取 Linux 主机的 NVIDIA GPU、GPU 计算进程、CPU 负载、内存和本地磁盘。启动时会打开 Windows 默认浏览器。

## 启动

在 Ubuntu WSL 终端中运行，需有 Python 3.8+、OpenSSH 客户端和可调用的 Windows PowerShell。无需安装 Python 包。

```bash
cd ~/projects/LabManager
./start.sh
```

网页地址为 [http://127.0.0.1:8765](http://127.0.0.1:8765)。终端按 Ctrl+C 停止服务。端口被占用时，可用 `./start.sh --port 8766`。测试时可加 `--no-browser`。

## 添加主机

- **密码登录**。点击「添加主机」，输入 IP、SSH 用户名和端口。核对页面显示的指纹与管理员提供的指纹一致，再输入密码并保存。远端须允许 SSH 密码认证。验证成功后会更新当前列表，重启时自动读取保存的主机。
- **密钥登录**。首次从 Git 克隆后，可将 `hosts.example.json` 复制为 `hosts.local.json`，然后填写实际地址、用户名和密钥路径。新增或更改密钥主机后重启 LabManager。先在 WSL 用 SSH 核对并信任新主机的指纹。已有 `known_hosts` 和 SSH agent 会继续使用。

启动脚本会优先从当前终端复用实验室密钥，也会检查由当前 WSL 用户拥有的已有 agent。如果没有找到已加载的密钥，在启动 LabManager 的同一终端检查并加载。如果没有 agent，先运行 `eval "$(ssh-agent -s)"`。

```bash
ssh-add -l
ssh-add ~/.ssh/id_ed25519_lab
```

密码由 Windows 当前用户的 DPAPI 加密，保存在项目的 `.labmanager/hosts.json`。这份文件及 `hosts.local.json` 已被 Git 忽略。同一 Windows 用户下可在重启后继续监控。需要删除或更新密码主机时，先停止 LabManager，在 `.labmanager/hosts.json` 中删除对应条目并保留有效的 JSON 数组，再启动并重新添加。保留项目目录即可保留列表。

## 看板指标

- 自动刷新默认每 30 秒，也可调整间隔、关闭或立即刷新。连接失败按主机显示，个别采集命令失败时会显示仍可读取的指标。
- 疑似空闲默认要求全部 GPU 利用率 ≤ 5%、每张卡显存占用 ≤ 512 MiB，且确认无 GPU 计算进程。数据缺失时不会把主机算作空闲。该状态仅代表这次采样。
- 磁盘默认在 90% 显示预警，95% 显示严重。阈值和空闲规则都可以在 `hosts.local.json` 中调整。
- CPU 显示 1、5、15 分钟负载。RAM 已用量为总量减可用量。磁盘只列出本地文件系统。
- 服务只监听 `127.0.0.1`，远端 SSH 命令仅采集数据。主机下线时检查实验室网络或 VPN，认证失败时检查远端用户名、密钥授权和当前终端的 agent。

## 测试

```bash
python3 -m unittest discover -s tests -v
LABMANAGER_TEST_DPAPI=1 python3 -m unittest discover -s tests -v
```

第二条命令还会在 WSL 中调用 Windows 凭据保护，验证加密和解密。其余测试使用模拟主机，覆盖采集解析、登录后保存、重启恢复、本机网页接口和 SSH 密码传递。
