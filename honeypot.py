# =========================
# Honeypot++ SSH Deception System
# =========================
# This program implements a low-interaction SSH honeypot using Paramiko.
# It accepts all credentials, emulates basic shell commands, and logs
# attacker behavior (credentials + commands) for analysis.
#
# IMPORTANT:
# - Deploy ONLY in isolated lab environments
# - Do NOT expose to production or the public internet
# =========================

import socket
import threading
import json
import time
import os
import random
import platform
import paramiko

from concurrent.futures import ThreadPoolExecutor
from fake_filesystem import FAKE_FS, FILE_CONTENTS
from profiles import classify

# Generate a temporary RSA host key for the SSH server
HOST = "0.0.0.0"
PORT = 2222
HOST_KEY_PATH = "ssh_host_rsa.key"

OS_NAME = os.name                    
SYSTEM = platform.system()     
NODE = platform.node()                  # hostname
RELEASE = platform.release()  
VERSION = platform.version()
MACHINE = platform.machine()  
PROCESSOR = platform.processor()

executor = ThreadPoolExecutor(max_workers=50)

UNAME_A = f"{SYSTEM} {NODE} {RELEASE} {VERSION} {MACHINE}"

# Load an existing SSH host key if present.
# Otherwise, generate and store a new one.
def load_or_create_host_key(path):
    if os.path.exists(path):
        return paramiko.RSAKey(filename=path)

    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(path)
    return key

HOST_KEY = load_or_create_host_key(HOST_KEY_PATH)

# Log file where attacker activity is stored
LOG_FILE = "logs/honeypot.log"

# Ensure the logs directory exists
os.makedirs("logs", exist_ok=True)

# defines how the SSH server behaves during authentication & session setup. It subclasses Paramiko's ServerInterface.
class HoneypotSSH(paramiko.ServerInterface):
    def __init__(self, addr):
        if not isinstance(addr, (tuple, list)) or len(addr) != 2:
            raise ValueError("addr must be a (host, port) tuple or list")
        host, port = addr
        if not isinstance(host, str) or not host.strip():
            raise ValueError("addr host must be a non-empty string")
        # Exclude bool because bool is a subclass of int in Python
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError("addr port must be an integer between 0 and 65535")
        self.addr = addr
        self.event = threading.Event()
        self.commands = []
        self.cwd = "/"  # current working directory
        self.username = None
        self.password = None

    # Accept ANY username/password
    def check_auth_password(self, username, password):
        self.username = username
        self.password = password
        return paramiko.AUTH_SUCCESSFUL  # accept everything
    
    # Only allow password authentication
    def get_allowed_auths(self, username):
        return "password"
    
    # Allow only session channels (no port forwarding, etc.)
    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    # Allow an interactive shell
    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

# Simulate human reaction + system processing time.
def command_delay(cmd):
    base_delay = random.uniform(0.08, 0.15)   # thinking time
    length_delay = min(len(cmd) * 0.0051, 0.15)  # longer commands will create longer delay
    jitter = random.uniform(0.02, 0.1)

    time.sleep(base_delay + length_delay + jitter)

# Writes attacker activity as JSON (SIEM-friendly)
log_lock = threading.Lock()

def log_event(data):
    with log_lock:
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(data, separators=(",", ":")) + "\n")

# Handles a single SSH connection from start to finish
def handle_connection(client, addr):
    # Wrap raw socket in a Paramiko SSH transport
    transport = paramiko.Transport(client)
    transport.add_server_key(HOST_KEY)

    # create a new SSH server instance
    server = HoneypotSSH(addr)

    # start SSH negotiation (key exchange, encryption, auth)
    try:
        transport.start_server(server=server)
    except paramiko.SSHException:
        return

    # accept SSH channel
    chan = transport.accept(20)
    if chan is None:
        return

    # wait for shell request to be confirmed
    server.event.wait(10)
    banner = (
    f"Welcome to {SYSTEM} {RELEASE} ({MACHINE})\n"
    f"Last login: {time.ctime()} from {addr[0]}\n"
    "$ "
    )

    # Track how the session ended so a dropped client is not logged as a clean one
    close_reason = None

    try:
        chan.send(banner.encode())
    except (paramiko.SSHException, OSError) as exc:
        # the client hung up before the banner landed; still log the attempt
        close_reason = f"banner_failed: {exc}"

    while close_reason is None:
        try:
            # Receive encrypted command data
            chan.settimeout(300)

            try:
                cmd = chan.recv(1024)
            except socket.timeout:
                close_reason = "idle_timeout"
                break
            if not cmd:
                close_reason = "client_closed"
                break

            # decode safely (ignore binary/control chars)
            decoded_cmd = cmd.decode(errors="ignore").strip()
            server.commands.append(decoded_cmd)

            # generate fake command output
            command_delay(decoded_cmd) 

            response = emulate_command(decoded_cmd, server)

            # Send output back to attacker
            chan.send(response.encode() + b"\n$ ")

        except paramiko.SSHException as exc:
            # a broken transport or channel ends the session; keep what was captured
            close_reason = f"ssh_error: {exc}"
        except OSError as exc:
            # the client socket went away mid-command; keep what was captured
            close_reason = f"connection_lost: {exc}"
        except Exception as exc:
            # an emulation bug must not discard the session log, so record it instead
            close_reason = f"internal_error: {type(exc).__name__}: {exc}"

    # Log full attacker session
    log_event({
        "timestamp": time.time(),
        "source_ip": addr[0],
        "username": server.username,
        "password": server.password,
        "commands": server.commands,
        "profile": classify(server.commands),
        "close_reason": close_reason
    })

    # clean up connection
    try:
        chan.close()
    except Exception:
        pass

    try:
        transport.close()
    except Exception:
        pass


# Resolve relative or absolute paths against the current working directory
def _resolve_path(current_cwd, target):
    if target == "..":
        return "/".join(current_cwd.rstrip("/").split("/")[:-1]) or "/"
    if target.startswith("/"):
        return target
    return f"{current_cwd.rstrip('/')}/{target}"

# provides believable but harmless responses to common commands
def emulate_command(cmd, server=None):
    parts = cmd.split()

    if not parts:
        return ""

    # Basic identity commands
    if cmd == "whoami":
        return "root"

    if cmd == "id":
        return "uid=0(root) gid=0(root) groups=0(root) context=system_u:system_r:unconfined_t:s0"

    if parts[0] == "uname":
        if "-a" in parts:
            return UNAME_A
        return SYSTEM

    # Directory handling
    if parts[0] == "pwd":
        return server.cwd if server else "/"

    if parts[0] == "cd":
        target = parts[1] if len(parts) > 1 else "/"
        current_cwd = server.cwd if server else "/"
        new_path = _resolve_path(current_cwd, target)

        if new_path in FAKE_FS:
            if server:
                server.cwd = new_path
            return ""

        return f"bash: cd: {target}: No such file or directory"

    # File listing
    if parts[0] == "ls":
        current_cwd = server.cwd if server else "/"
        path = current_cwd if len(parts) == 1 else parts[1]
        return "  ".join(FAKE_FS.get(path, []))

    # File reading
    if parts[0] == "cat":
        if len(parts) < 2:
            return "cat: missing file operand"

        file_path = parts[1]
        current_cwd = server.cwd if server else "/"
        resolved_path = _resolve_path(current_cwd, file_path)

        return FILE_CONTENTS.get(resolved_path, "Permission denied")

    # Echo
    if parts[0] == "echo":
        return " ".join(parts[1:])

    # Process / network info
    if cmd == "ps":
        return (
            "PID TTY      TIME CMD\n"
            "1   ?        00:00 init\n"
            "1337 pts/0   00:00 bash\n"
        )

    if cmd in ("ifconfig", "ip a"):
        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING>\n"
            "inet 10.0.0.10 netmask 255.255.255.0\n"
        )

    # History
    if cmd == "history" and server:
        return "\n".join(
            f"{i+1}  {c}" for i, c in enumerate(server.commands)
        )

    # Exit
    if cmd in ("exit", "logout"):
        return "logout"

    return "command not found"

# creates a TCP listener and spawns a thread per connection
def start_honeypot():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 2222))
    sock.listen(100)

    print("[+] SSH Honeypot++ listening on port 2222")

    try:
        while True:
            client, addr = sock.accept()
            executor.submit(handle_connection, client, addr)
    finally:
        sock.close()

if __name__ == "__main__":
    start_honeypot()

def load_env_defaults(path: str) -> dict:
    """Loads environment defaults from file path."""
    raise NotImplementedError("load_env_defaults not implemented")
