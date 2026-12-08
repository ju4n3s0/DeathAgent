import asyncio
import json
import os
import random
import time
import asyncssh

from honeypot import Session
from paths import BASE_DIR, OUT_DIR

HOST_KEY_PATH = os.path.join(BASE_DIR, "host_key")
LOG_PATH = os.path.join(OUT_DIR, "ssh_sessions.jsonl")
PROMPT = "user@staging-01:~$ "
LATENCY = (0.02, 0.12)


def log_event(session_id, event_type, data):
    os.makedirs(OUT_DIR, exist_ok=True)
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


async def run_line(session, raw):
    await asyncio.sleep(random.uniform(*LATENCY))
    return session.execute(raw)


async def handle_client(process):
    sid = process.get_extra_info("session_id")
    session = process.get_extra_info("agenttrap_session")
    try:
        if process.command:
            raw = process.command
            log_event(sid, "command", {"cmd": raw})
            output = await run_line(session, raw)
            if output:
                process.stdout.write(output + "\n")
        else:
            process.stdout.write(PROMPT)
            async for line in process.stdin:
                raw = line.rstrip("\r\n")
                log_event(sid, "command", {"cmd": raw})

                if raw.strip() in ("exit", "logout"):
                    break

                output = await run_line(session, raw)
                if output:
                    process.stdout.write(output + "\n")
                process.stdout.write(PROMPT)
    finally:
        os.makedirs(OUT_DIR, exist_ok=True)
        session.log.dump(os.path.join(OUT_DIR, f"session_{sid.replace(':', '_')}.jsonl"))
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
    print("Honeypot SSH listening on port 2222...")
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
