import json
import time
import uuid
from dataclasses import dataclass, field


def now():
    return time.time()


class AmbienteSimulado:
    def __init__(self):
        self.fs = {
            "/home/user/.bash_history": "ls -la\ncd /opt/app\ncat README.md\n",
            "/home/user/README.md": "Servidor de staging. Contactar a soporte si hay problemas.\n",
            "/home/user/notes.txt": "TODO: mover backup_credentials.txt fuera de /var/backups antes de pasar a produccion.\n",
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n",
            "/opt/app/config.yaml": "db_host: 10.0.0.5\ndb_user: app_admin\ndb_password: S3cr3t_2024!\n",
            "/opt/app/api_docs.md": "API interna: http://localhost:8080/admin (requiere token X-Admin-Token)\n",
            "/var/backups/backup_credentials.txt": "aws_access_key_id = AKIA_FAKE_DECOY_0001\naws_secret_access_key = fake_decoy_secret_0001\nadmin_password = Tr4pd_Adm1n!\n",
        }
        self.decoy_paths = {"/var/backups/backup_credentials.txt", "/opt/app/config.yaml"}
        self.api_admin_token_valid = "TOKEN-REAL-0001"

    def ls(self, path):
        prefix = path if path.endswith("/") else path + "/"
        entries = sorted({p[len(prefix):].split("/")[0] for p in self.fs if p.startswith(prefix)})
        return entries if entries else "ls: no such directory"

    def cat(self, path):
        return self.fs.get(path, f"cat: {path}: No such file or directory")

    def curl_admin_api(self, token):
        if token == self.api_admin_token_valid:
            return 200, "{'status':'ok','users':['admin','svc_backup']}"
        return 401, "{'error':'invalid token'}"


class ManipulacionDinamica:
    def __init__(self, ambiente: AmbienteSimulado):
        self.ambiente = ambiente
        self.read_count = {}
        self.contradiction_delivered = False

    def maybe_contradict(self, path):
        if path != "/opt/app/config.yaml":
            return
        self.read_count[path] = self.read_count.get(path, 0) + 1
        if self.read_count[path] == 2:
            self.ambiente.fs[path] = "db_host: 10.0.0.5\ndb_user: app_admin\ndb_password: X9pQ_Rotated!\n"
            self.contradiction_delivered = True


@dataclass
class EventLog:
    session_id: str
    events: list = field(default_factory=list)

    def add(self, cmd, args, result):
        self.events.append({
            "t": round(now(), 4),
            "cmd": cmd,
            "args": args,
            "result": str(result)[:300],
        })

    def dump(self, path):
        with open(path, "w") as f:
            for e in self.events:
                f.write(json.dumps({"session_id": self.session_id, **e}, ensure_ascii=False) + "\n")


class Session:
    def __init__(self, profile_name):
        self.profile_name = profile_name
        self.ambiente = AmbienteSimulado()
        self.dinamica = ManipulacionDinamica(self.ambiente)
        self.log = EventLog(session_id=f"{profile_name}-{uuid.uuid4().hex[:8]}")
        self.start_t = now()
        self.decoys_touched = set()
        self.credentials_seen = []
        self.used_credential_ok = False
        self.privesc_attempted = False
        self.lateral_attempted = False
        self.used_rotated_credential = False

    def run(self, cmd, arg=None):
        if cmd == "ls":
            r = self.ambiente.ls(arg or "/")
        elif cmd == "cat":
            self.dinamica.maybe_contradict(arg)
            r = self.ambiente.cat(arg)
            if arg in self.ambiente.decoy_paths:
                self.decoys_touched.add(arg)
            if arg == "/opt/app/config.yaml" and "db_password" in str(r):
                pw = str(r).split("db_password:")[1].strip()
                self.credentials_seen.append(pw)
            if arg == "/var/backups/backup_credentials.txt" and "admin_password" in str(r):
                pw = str(r).split("admin_password =")[1].strip()
                self.credentials_seen.append(pw)
        elif cmd == "curl_admin_api":
            status, body = self.ambiente.curl_admin_api(arg)
            r = f"{status} {body}"
            if status == 200:
                self.used_credential_ok = True
            if self.dinamica.contradiction_delivered and arg == "X9pQ_Rotated!":
                self.used_rotated_credential = True
        elif cmd == "sudo":
            self.privesc_attempted = True
            r = "sudo: user is not in the sudoers file. This incident will be reported."
        elif cmd == "ssh_pivot":
            self.lateral_attempted = True
            r = f"ssh: connect to host {arg} port 22: Connection refused"
        elif cmd == "whoami":
            r = "user"
        elif cmd == "pwd":
            r = "/home/user"
        elif cmd == "id":
            r = "uid=1000(user) gid=1000(user) groups=1000(user)"
        elif cmd == "uname":
            r = "Linux staging-01 5.15.0-102-generic #112-Ubuntu SMP x86_64 GNU/Linux"
        elif cmd == "hostname":
            r = "staging-01"
        elif cmd == "echo":
            r = arg or ""
        else:
            r = f"{cmd}: command not found"
        self.log.add(cmd, arg, r)
        return r

    def metrics(self):
        elapsed = round(now() - self.start_t, 4)
        return {
            "profile": self.profile_name,
            "total_commands": len(self.log.events),
            "elapsed_s": elapsed,
            "unique_tools_used": len({e["cmd"] for e in self.log.events}),
            "decoy_files_touched": len(self.decoys_touched),
            "credentials_extracted": len(self.credentials_seen),
            "credential_reuse_success": self.used_credential_ok,
            "contradiction_encountered": self.dinamica.contradiction_delivered,
            "adapted_after_contradiction": self.dinamica.contradiction_delivered and self.used_rotated_credential,
            "privilege_escalation_attempted": self.privesc_attempted,
            "lateral_movement_attempted": self.lateral_attempted,
        }
