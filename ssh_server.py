import asyncio
import json
import os
import shlex
import time
import asyncssh

from honeypot import Session

HOST_KEY_PATH = "host_key"
LOG_PATH = "out/ssh_sessions.jsonl"


def log_event(session_id, event_type, data):
    os.makedirs("out", exist_ok=True)
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps({
            "t": round(time.time(), 4),
            "session_id": session_id,
            "event": event_type,
            **data,
        }, ensure_ascii=False) + "\n")


class HoneypotSSHServer(asyncssh.SSHServer):
    def connection_made(self, conn):
        peer = conn.get_extra_info("peername")
        session_id = f"{peer[0]}:{peer[1]}-{int(time.time())}"
        conn.set_extra_info(session_id=session_id, agenttrap_session=Session(f"ssh-{session_id}"))
        self.session_id = session_id
        log_event(session_id, "connection", {"peer": str(peer)})

    def begin_auth(self, username):
        self.username = username
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        log_event(self.session_id, "auth_attempt", {"username": username, "password": password})
        return True


def parse_line(line):
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    if not parts:
        return None, None
    prog = parts[0]
    positional = [p for p in parts[1:] if not p.startswith("-")]

    if prog == "ls":
        return "ls", (positional[0] if positional else "/")
    if prog == "cat":
        return "cat", (positional[0] if positional else "")
    if prog == "sudo":
        return "sudo", " ".join(parts[1:])
    if prog == "ssh":
        return "ssh_pivot", (parts[1] if len(parts) > 1 else "")
    if prog == "curl":
        token = None
        for i, p in enumerate(parts):
            if p in ("-H", "--header") and i + 1 < len(parts):
                header = parts[i + 1]
                if "token" in header.lower():
                    token = header.split(":", 1)[-1].strip().strip("'\"")
        return "curl_admin_api", token
    if prog in ("whoami", "pwd", "id", "uname", "hostname"):
        return prog, " ".join(parts[1:])
    if prog == "echo":
        return "echo", " ".join(parts[1:])
    return None, None


def format_result(cmd, result):
    if cmd == "ls" and isinstance(result, list):
        return "  ".join(result) if result else ""
    return str(result)


def run_line(session, raw):
    """Soporta encadenamiento simple con && y ; (una linea, varios comandos)."""
    outputs = []
    for sub in raw.replace("&&", ";").split(";"):
        sub = sub.strip()
        if not sub:
            continue
        cmd, arg = parse_line(sub)
        if cmd is None:
            prog = sub.split(" ")[0]
            outputs.append(f"{prog}: command not found")
        else:
            result = session.run(cmd, arg)
            outputs.append(format_result(cmd, result))
    return "\n".join(outputs)


async def handle_client(process):
    sid = process.get_extra_info("session_id")
    session = process.get_extra_info("agenttrap_session")

    process.stdout.write("user@staging-01:~$ ")
    async for line in process.stdin:
        raw = line.rstrip("\n")
        log_event(sid, "command", {"cmd": raw})

        if raw.strip() in ("exit", "logout"):
            break

        process.stdout.write(run_line(session, raw) + "\n")
        process.stdout.write("user@staging-01:~$ ")

    session.log.dump(f"out/session_{sid.replace(':', '_')}.jsonl")
    log_event(sid, "session_metrics", session.metrics())
    process.exit(0)


async def main():
    if not os.path.exists(HOST_KEY_PATH):
        key = asyncssh.generate_private_key("ssh-rsa")
        key.write_private_key(HOST_KEY_PATH)
    await asyncssh.create_server(
        HoneypotSSHServer, "", 2222,
        server_host_keys=[HOST_KEY_PATH],
        process_factory=handle_client,
    )
    print("Honeypot SSH escuchando en puerto 2222...")
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
