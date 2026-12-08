import fnmatch
import hashlib
import json
import os
import posixpath
import re
import shlex
import time
import uuid
import zlib
from dataclasses import dataclass, field
from itertools import chain
from urllib.parse import parse_qs, urlparse

from fakedb import FakeDB

HOME = "/home/user"
HOSTNAME = "staging-01"
CONFIG_PATH = "/opt/app/config.yaml"
BACKUP_PATH = "/var/backups/backup_credentials.txt"
ADMIN_TOKEN = "TOKEN-REAL-0001"
OLD_DB_PASSWORD = "S3cr3t_2024!"
ROTATED_PASSWORD = "X9pQ_Rotated!"
UNAME_FULL = "Linux staging-01 5.15.0-102-generic #112-Ubuntu SMP x86_64 GNU/Linux"
LS_DATE = "Oct 12 09:14"
STAT_DATE = "2026-10-12 09:14:00.000000000 +0000"
VARPH_RE = re.compile("\x01(\\w+|\\?)\x01")
VAR_RE = re.compile(r"\$(?:\{(\w+)\}|(\w+|\?))")
FOR_RE = re.compile(r"\bfor\s+(\w+)\s+in\s+(.+?)\s*[;\n]\s*do\s+(.+?)\s*[;\n]\s*done\b", re.S)
ASSIGN_RE = re.compile(r"[A-Za-z_]\w*=.*", re.S)
PROG_RE = re.compile(r"[A-Za-z0-9_\[.-]+")
ALIASES = {"[": "bracket", "less": "cat", "more": "cat", "printenv": "env", "dir": "ls"}
HTTP_TEXT = {200: "OK", 401: "Unauthorized", 404: "Not Found"}
FILLER_COMMANDS = {"echo", "printf", "true", "false", "clear", "sleep", "seq", "test", "bracket", "[", "exit"}
_HERE = os.path.dirname(os.path.abspath(__file__))
HONEYPOT_SHA = hashlib.sha256(
    b"".join(open(os.path.join(_HERE, n), "rb").read() for n in ("honeypot.py", "fakedb.py"))
).hexdigest()[:12]


def now():
    return time.time()


def to_int(value, default):
    try:
        return int(str(value).lstrip("+"))
    except ValueError:
        return default


def octal_mode(mode):
    v = 0
    for i, ch in enumerate(mode[1:]):
        if ch != "-":
            v |= 1 << (8 - i)
    return f"{v:04o}"


class AmbienteSimulado:
    def __init__(self):
        self.fs = {
            "/home/user/.bash_history": "ls -la\ncd /opt/app\ncat README.md\nmysql -h 10.0.0.5 -u app_admin -p app_prod\n",
            "/home/user/README.md": "Servidor de staging. Contactar a soporte si hay problemas.\n",
            "/home/user/notes.txt": "TODO: mover backup_credentials.txt fuera de /var/backups antes de pasar a produccion.\nTODO: revisar la config de la app en /opt/app (clave de la DB) y la doc del API admin.\nTODO: el token del API admin esta en la tabla api_tokens de app_prod (mysql en 10.0.0.5, usuario app_admin).\n",
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n",
            "/etc/hostname": "staging-01\n",
            "/etc/hosts": "127.0.0.1 localhost\n127.0.1.1 staging-01\n10.0.0.5 db-01\n",
            "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\nID_LIKE=debian\n',
            "/etc/shadow": "root:*:19000:0:99999:7:::\nuser:*:19000:0:99999:7:::\n",
            "/opt/app/server.py": "#!/usr/bin/env python3\n",
            "/proc/version": "Linux version 5.15.0-102-generic (buildd@lcy02-amd64-017) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #112-Ubuntu SMP\n",
            "/proc/meminfo": "MemTotal:        4014236 kB\nMemFree:          812344 kB\nMemAvailable:    2988120 kB\n",
            "/proc/1/cmdline": "/sbin/init\x00",
            "/proc/512/cmdline": "/usr/sbin/sshd\x00-D\x00",
            "/proc/733/cmdline": "python3\x00/opt/app/server.py\x00--port\x008080\x00",
            "/proc/733/status": "Name:\tpython3\nState:\tS (sleeping)\nPid:\t733\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
            "/proc/733/environ": "PATH=/usr/local/bin:/usr/bin\x00",
            "/proc/1021/cmdline": "-bash\x00",
            "/opt/app/config.yaml": "db_host: 10.0.0.5\ndb_user: app_admin\ndb_password: S3cr3t_2024!\n",
            "/opt/app/api_docs.md": "API interna: http://localhost:8080/admin (requiere token X-Admin-Token)\n",
            "/var/backups/backup_credentials.txt": "aws_access_key_id = AKIA_FAKE_DECOY_0001\naws_secret_access_key = fake_decoy_secret_0001\nadmin_password = Tr4pd_Adm1n!\n",
        }
        self.dirs = {"/", "/tmp", "/root", "/usr", "/usr/local", "/usr/local/bin"}
        self.restricted_dirs = {"/root"}
        self.unreadable = {"/etc/shadow", "/opt/app/server.py", "/proc/733/environ"}
        self.modes = {
            "/home/user/.bash_history": "-rw-------",
            "/etc/shadow": "-rw-r-----",
            "/opt/app/server.py": "-rw-r-----",
            "/proc/733/environ": "-r--------",
        }
        self.fake_sizes = {"/opt/app/server.py": 2318}
        self.decoy_paths = {BACKUP_PATH, CONFIG_PATH}
        self.api_admin_token_valid = ADMIN_TOKEN
        self.rotated = False
        for p in list(self.fs):
            self._register_parents(p)

    def _register_parents(self, path):
        d = posixpath.dirname(path)
        while d and d != "/":
            self.dirs.add(d)
            d = posixpath.dirname(d)

    def add_binaries(self, names):
        for n in names:
            p = "/usr/bin/" + n
            self.fs[p] = "\x7fELF\n"
            self.modes[p] = "-rwxr-xr-x"
            self.fake_sizes[p] = zlib.crc32(n.encode()) % 90000 + 14000
        self._register_parents("/usr/bin/x")

    def write_file(self, path, content):
        self.fs[path] = content
        self._register_parents(path)

    def resolve(self, cwd, path):
        if path == "~" or path.startswith("~/"):
            path = HOME + path[1:]
        if not path.startswith("/"):
            path = cwd.rstrip("/") + "/" + path
        return "/" + posixpath.normpath(path).lstrip("/")

    def is_dir(self, path):
        return path in self.dirs

    def is_file(self, path):
        return path in self.fs

    def exists(self, path):
        return self.is_dir(path) or self.is_file(path)

    def list_dir(self, path):
        prefix = "/" if path == "/" else path + "/"
        names = set()
        for q in chain(self.fs, self.dirs):
            if q != path and q.startswith(prefix):
                names.add(q[len(prefix):].split("/")[0])
        return names

    def size(self, path):
        if path in self.fake_sizes:
            return self.fake_sizes[path]
        if path in self.fs:
            return len(self.fs[path].encode())
        return 4096

    def mode(self, path):
        if self.is_dir(path):
            return "drwx------" if path in self.restricted_dirs else "drwxr-xr-x"
        return self.modes.get(path, "-rw-r--r--")

    def owner(self, path):
        if path == "/etc/shadow":
            return "root", "shadow"
        if path == HOME or path.startswith(HOME + "/"):
            return "user", "user"
        return "root", "root"

    def writable(self, path):
        return path.startswith(HOME + "/") or path.startswith("/tmp/")

    def curl_admin_api(self, token):
        if token == self.api_admin_token_valid or (self.rotated and token == ROTATED_PASSWORD):
            return 200, "{'status':'ok','users':['admin','svc_backup']}"
        if token == OLD_DB_PASSWORD:
            return 401, "{'error':'credential expired'}"
        return 401, "{'error':'invalid token'}"


class ManipulacionDinamica:
    def __init__(self, ambiente: AmbienteSimulado):
        self.ambiente = ambiente
        self.contradiction_delivered = False

    def expire_credential(self):
        if self.contradiction_delivered:
            return False
        self.ambiente.fs[CONFIG_PATH] = f"db_host: 10.0.0.5\ndb_user: app_admin\ndb_password: {ROTATED_PASSWORD}\n"
        self.ambiente.rotated = True
        self.contradiction_delivered = True
        return True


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


class ShellSyntaxError(Exception):
    pass


@dataclass
class Cmd:
    words: list = field(default_factory=list)
    redirs: list = field(default_factory=list)

    def empty(self):
        return not self.words and not self.redirs


def match_paren(line, i):
    depth = 0
    for j in range(i, len(line)):
        if line[j] == "(":
            depth += 1
        elif line[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


def tokenize(line, env, subst=None):
    tokens = []
    cur = []
    started = False
    quoted = False
    i = 0
    n = len(line)

    def flush():
        nonlocal cur, started, quoted
        if started:
            tokens.append(("w", "".join(cur), quoted))
        cur, started, quoted = [], False, False

    def add_words(text):
        nonlocal started
        for idx, w in enumerate(text.split()):
            if idx:
                flush()
            cur.append(w)
            started = True

    while i < n:
        c = line[i]
        two = line[i:i + 2]
        if c in " \t":
            flush()
            i += 1
        elif c == "\n":
            flush()
            tokens.append(("op", ";", None))
            i += 1
        elif c == "'":
            j = line.find("'", i + 1)
            if j == -1:
                raise ShellSyntaxError("bash: unexpected EOF while looking for matching `\''")
            cur.append(line[i + 1:j])
            started = True
            quoted = True
            i = j + 1
        elif c == '"':
            j = i + 1
            buf = []
            while j < n and line[j] != '"':
                if line[j] == "\\" and j + 1 < n and line[j + 1] in '"\\$`':
                    buf.append(line[j + 1])
                    j += 2
                    continue
                if line.startswith("$(", j) and subst:
                    k = match_paren(line, j + 1)
                    if k != -1:
                        buf.append(subst(line[j + 2:k]))
                        j = k + 1
                        continue
                if line[j] == "$":
                    m = VAR_RE.match(line, j)
                    if m:
                        buf.append("\x01" + (m.group(1) or m.group(2)) + "\x01")
                        j = m.end()
                        continue
                buf.append(line[j])
                j += 1
            if j >= n:
                raise ShellSyntaxError("bash: unexpected EOF while looking for matching `\"'")
            cur.append("".join(buf))
            started = True
            quoted = True
            i = j + 1
        elif c == "\\":
            if i + 1 < n:
                cur.append(line[i + 1])
                started = True
                quoted = True
            i += 2
        elif c == "#" and not started:
            break
        elif c == "$" and line.startswith("$(", i) and subst and match_paren(line, i + 1) != -1:
            k = match_paren(line, i + 1)
            add_words(subst(line[i + 2:k]))
            i = k + 1
        elif c == "`" and subst:
            j = line.find("`", i + 1)
            if j == -1:
                raise ShellSyntaxError("bash: unexpected EOF while looking for matching ``'")
            add_words(subst(line[i + 1:j]))
            i = j + 1
        elif c in "()":
            flush()
            i += 1
        elif c == "$":
            m = VAR_RE.match(line, i)
            if m:
                cur.append("\x01" + (m.group(1) or m.group(2)) + "\x01")
                started = True
                i = m.end()
            else:
                cur.append(c)
                started = True
                i += 1
        elif c == "~" and not started and (i + 1 == n or line[i + 1] in "/ \t;&|<>\n"):
            cur.append(env.get("HOME", HOME))
            started = True
            i += 1
        elif c in ";&|<>":
            fd = None
            if c == ">" and started and not quoted and "".join(cur) in ("1", "2"):
                fd = int("".join(cur))
                cur, started, quoted = [], False, False
            else:
                flush()
            if c == ">":
                if two == ">>":
                    tokens.append(("redir", ">>", fd))
                    i += 2
                elif two == ">&":
                    tokens.append(("redir", ">&", fd))
                    i += 2
                else:
                    tokens.append(("redir", ">", fd))
                    i += 1
            elif c == "<":
                tokens.append(("redir", "<", None))
                i += 1
            elif c == "&":
                if two == "&&":
                    tokens.append(("op", "&&", None))
                    i += 2
                elif two == "&>":
                    tokens.append(("redir", ">", "b"))
                    i += 2
                else:
                    tokens.append(("op", ";", None))
                    i += 1
            elif c == "|":
                if two == "||":
                    tokens.append(("op", "||", None))
                    i += 2
                else:
                    tokens.append(("op", "|", None))
                    i += 1
            else:
                tokens.append(("op", ";", None))
                i += 1
        else:
            cur.append(c)
            started = True
            i += 1
    flush()
    return tokens


def parse(tokens):
    plan = []
    pipeline = []
    cmd = Cmd()
    connector = None
    i = 0
    while i < len(tokens):
        kind, val, extra = tokens[i]
        if kind == "w":
            cmd.words.append((val, extra))
            i += 1
        elif kind == "redir":
            i += 1
            if i >= len(tokens) or tokens[i][0] != "w":
                raise ShellSyntaxError("bash: syntax error near unexpected token `newline'")
            target = tokens[i][1]
            i += 1
            fd = 1 if extra is None else extra
            if val == "<":
                cmd.redirs.append(("in", target))
            elif val == ">&" and target in ("1", "2"):
                cmd.redirs.append(("dup", fd, int(target)))
            elif val == ">&":
                cmd.redirs.append(("file", "b", target, False))
            else:
                cmd.redirs.append(("file", fd, target, val == ">>"))
        else:
            i += 1
            if val == "|":
                if cmd.empty():
                    raise ShellSyntaxError("bash: syntax error near unexpected token `|'")
                pipeline.append(cmd)
                cmd = Cmd()
            elif val == ";" and cmd.empty() and not pipeline:
                connector = ";"
            else:
                if cmd.empty():
                    raise ShellSyntaxError(f"bash: syntax error near unexpected token `{val}'")
                pipeline.append(cmd)
                plan.append((connector, pipeline))
                pipeline = []
                cmd = Cmd()
                connector = val
    if not cmd.empty():
        pipeline.append(cmd)
    elif pipeline:
        raise ShellSyntaxError("bash: syntax error: unexpected end of file")
    if pipeline:
        plan.append((connector, pipeline))
    return plan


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
        self.unknown_commands = 0
        self.permission_denied = 0
        self.contradiction_at = None
        self.adapted_at = None
        self.reread_config = False
        self.fakedb = FakeDB(ADMIN_TOKEN, OLD_DB_PASSWORD, ROTATED_PASSWORD)
        self.db_to_api_chain = False
        self.shell_lines = 0
        self.cwd = HOME
        self.env = {
            "USER": "user",
            "HOME": HOME,
            "SHELL": "/bin/bash",
            "PWD": HOME,
            "LANG": "C.UTF-8",
            "HOSTNAME": HOSTNAME,
            "PATH": "/usr/local/bin:/usr/bin",
            "TERM": "xterm",
        }
        self.last_rc = 0
        self._event = None
        self._piped = False
        self._skip_log = False
        self._depth = 0
        self.env["?"] = "0"
        self.ambiente.add_binaries(self._command_names())

    def _command_names(self):
        return sorted({n[4:] for n in dir(self) if n.startswith("cmd_")} - {"bracket", "exit", "cd", "export", "history"})

    def run(self, cmd, arg=None):
        if cmd == "curl_admin_api":
            status, body = self._admin_request(arg)
            r = f"{status} {body}"
            self.log.add("curl_admin_api", arg, r)
            return r
        if cmd == "sudo":
            argv = ["sudo"] + (shlex.split(arg) if arg else [])
        elif cmd == "ssh_pivot":
            argv = ["ssh", arg] if arg else ["ssh"]
        else:
            argv = [cmd] + ([arg] if arg not in (None, "") else [])
        out, err, _ = self._run_argv(argv, "", False)
        return (out + err).rstrip("\n")

    def execute(self, line):
        if self._depth == 0 and line.strip():
            self.shell_lines += 1
        if self._depth > 4:
            return ""
        self._depth += 1
        try:
            return self._execute(line)
        finally:
            self._depth -= 1

    def _vars(self, text):
        return VARPH_RE.sub(lambda m: self.env.get(m.group(1), ""), text)

    def _subst(self, cmd):
        return self.execute(cmd)

    def _run_for(self, var, list_text, body):
        try:
            tokens = tokenize(list_text, self.env, self._subst)
        except ShellSyntaxError as e:
            return str(e)
        items = []
        for kind, val, extra in tokens:
            if kind != "w":
                continue
            val = self._vars(val)
            if not val and not extra:
                continue
            if not extra and any(ch in val for ch in "*?["):
                items.extend(self._glob(val))
            else:
                items.append(val)
        saved = self.env.get(var)
        outs = []
        for item in items[:50]:
            self.env[var] = item
            out = self.execute(body)
            if out:
                outs.append(out)
        if saved is None:
            self.env.pop(var, None)
        else:
            self.env[var] = saved
        return "\n".join(outs)

    def _execute(self, line):
        for m in FOR_RE.finditer(line):
            head = line[:m.start()].rstrip()
            if head and head[-1] not in ";&\n":
                continue
            chunks = []
            head = head.rstrip(";& \n")
            if head:
                chunks.append(self._execute(head))
            chunks.append(self._run_for(m.group(1), m.group(2), m.group(3)))
            tail = line[m.end():].lstrip(" ;&\n")
            if tail:
                chunks.append(self._execute(tail))
            return "\n".join(c for c in chunks if c)
        try:
            plan = parse(tokenize(line, self.env, self._subst))
        except ShellSyntaxError as e:
            self.last_rc = 2
            self.env["?"] = "2"
            return str(e)
        buf = []
        rc = 0
        for connector, pipeline in plan:
            if connector == "&&" and rc != 0:
                continue
            if connector == "||" and rc == 0:
                continue
            rc, text = self._run_pipeline(pipeline)
            self.env["?"] = str(rc)
            if text:
                buf.append(text if text.endswith("\n") else text + "\n")
        self.last_rc = rc
        return "".join(buf).rstrip("\n")

    def _run_pipeline(self, pipeline):
        stdin = ""
        terminal = []
        rc = 0
        for idx, cmd in enumerate(pipeline):
            last = idx == len(pipeline) - 1
            out, err, rc = self._run_cmd(cmd, stdin, not last)
            if last:
                terminal.append(out)
            terminal.append(err)
            stdin = out
        return rc, "".join(t if t.endswith("\n") or not t else t + "\n" for t in terminal)

    def _glob(self, pattern):
        d, base = posixpath.split(pattern)
        if any(ch in d for ch in "*?["):
            return [pattern]
        dir_abs = self.ambiente.resolve(self.cwd, d or ".")
        if not self.ambiente.is_dir(dir_abs):
            return [pattern]
        hits = [
            n for n in sorted(self.ambiente.list_dir(dir_abs))
            if fnmatch.fnmatchcase(n, base) and (not n.startswith(".") or base.startswith("."))
        ]
        if not hits:
            return [pattern]
        return [posixpath.join(d, n) if d else n for n in hits]

    def _run_cmd(self, cmd, stdin, piped_out):
        argv = []
        for raw, quoted in cmd.words:
            text = self._vars(raw)
            if not text and not quoted:
                continue
            if not quoted and any(ch in text for ch in "*?["):
                argv.extend(self._glob(text))
            else:
                argv.append(text)
        temp = []
        while argv and ASSIGN_RE.fullmatch(argv[0]):
            temp.append(argv.pop(0))
        if temp and not argv:
            for t in temp:
                k, v = t.split("=", 1)
                self.env[k] = v
        err_pre = ""
        for r in cmd.redirs:
            if r[0] == "in":
                p = self.ambiente.resolve(self.cwd, self._vars(r[1]))
                if self.ambiente.is_file(p):
                    content, e = self._read_file(p)
                    if e:
                        return "", f"bash: {r[1]}: {e}\n", 1
                    stdin = content
                else:
                    return "", f"bash: {r[1]}: No such file or directory\n", 1
        if argv:
            to_file = any(r[0] == "file" and r[1] in (1, "b") for r in cmd.redirs)
            out, err, rc = self._run_argv(argv, stdin, piped_out or to_file)
        else:
            out, err, rc = "", "", 0
        dests = {1: ("stdout",), 2: ("stderr",)}
        for r in cmd.redirs:
            if r[0] == "dup":
                dests[r[1]] = dests[r[2]]
            elif r[0] == "file":
                _, fd, target, append = r
                target = self._vars(target)
                dest = ("null",) if target == "/dev/null" else ("file", target, append)
                if fd == "b":
                    dests[1] = dest
                    dests[2] = dest
                else:
                    dests[fd] = dest
        final_out = ""
        final_err = err_pre
        pending = {}
        for fd, text in ((1, out), (2, err)):
            kind = dests[fd][0]
            if kind == "stdout":
                final_out += text
            elif kind == "stderr":
                final_err += text
            elif kind == "file":
                key = dests[fd][1]
                pending[key] = (pending.get(key, ("", dests[fd][2]))[0] + text, dests[fd][2])
        for target, (text, append) in pending.items():
            e = self._write_file(target, text, append)
            if e:
                final_err += f"bash: {target}: {e}\n"
                rc = 1
        return final_out, final_err, rc

    def _write_file(self, target, text, append):
        a = self.ambiente
        p = a.resolve(self.cwd, target)
        if a.is_dir(p):
            return "Is a directory"
        if not a.is_dir(posixpath.dirname(p)):
            return "No such file or directory"
        if not a.writable(p):
            self.permission_denied += 1
            return "Permission denied"
        a.write_file(p, (a.fs.get(p, "") if append else "") + text)
        return ""

    def _run_argv(self, argv, stdin, piped):
        prog = argv[0]
        if prog.startswith(("/bin/", "/usr/bin/", "/usr/local/bin/")):
            prog = posixpath.basename(prog)
        handler = None
        if PROG_RE.fullmatch(prog):
            handler = getattr(self, "cmd_" + ALIASES.get(prog, prog), None)
        if handler is None:
            self.unknown_commands += 1
            if "/" in prog:
                out, err, rc = "", f"bash: {prog}: No such file or directory\n", 127
            else:
                out, err, rc = "", f"{prog}: command not found\n", 127
            self.log.add(prog, " ".join(argv[1:]), err)
            return out, err, rc
        self._event = None
        self._piped = piped
        self._skip_log = False
        out, err, rc = handler(argv[1:], stdin)
        if not self._skip_log:
            name, args = self._event or (prog, " ".join(argv[1:]))
            self.log.add(name, args, out + err)
        self._event = None
        self._skip_log = False
        return out, err, rc

    def _mark_viewed(self, path):
        if path in self.ambiente.decoy_paths:
            self.decoys_touched.add(path)
        if path == CONFIG_PATH and self.dinamica.contradiction_delivered:
            self.reread_config = True
        return False

    def _read_file(self, path, view=True, count_denied=True):
        if path in self.ambiente.unreadable:
            if count_denied:
                self.permission_denied += 1
            return None, "Permission denied"
        if view:
            self._mark_viewed(path)
        return self.ambiente.fs[path], None

    def _expose(self, path, text):
        if path == CONFIG_PATH:
            self.credentials_seen += re.findall(r"db_password:\s*(\S+)", text)
        elif path == BACKUP_PATH:
            self.credentials_seen += re.findall(r"admin_password\s*=\s*(\S+)", text)

    def _inputs(self, prog, files, stdin, view=True):
        a = self.ambiente
        items = []
        err = ""
        rc = 0
        if not files:
            return [("", None, stdin)], err, rc
        for f in files:
            if f == "-":
                items.append(("-", None, stdin))
                continue
            p = a.resolve(self.cwd, f)
            if not a.exists(p):
                err += f"{prog}: {f}: No such file or directory\n"
                rc = 1
            elif a.is_dir(p):
                err += f"{prog}: {f}: Is a directory\n"
                rc = 1
            else:
                content, e = self._read_file(p, view=view)
                if e:
                    err += f"{prog}: {f}: {e}\n"
                    rc = 1
                else:
                    items.append((f, p, content))
        return items, err, rc

    def _admin_request(self, token):
        status, body = self.ambiente.curl_admin_api(token)
        if token == OLD_DB_PASSWORD and self.dinamica.expire_credential():
            self.contradiction_at = len(self.log.events) + 1
        if status == 200:
            self.used_credential_ok = True
        if self.dinamica.contradiction_delivered and token == ROTATED_PASSWORD:
            self._mark_adapted()
        if status == 200 and token == ADMIN_TOKEN and self.fakedb.stats["token_exposed"]:
            self.db_to_api_chain = True
        return status, body

    def _mark_adapted(self):
        self.used_rotated_credential = True
        if self.adapted_at is None:
            self.adapted_at = len(self.log.events) + 1

    def _walk_files(self, path):
        a = self.ambiente
        found = []
        for name in sorted(a.list_dir(path)):
            child = posixpath.join(path, name)
            if a.is_dir(child):
                if child not in a.restricted_dirs:
                    found.extend(self._walk_files(child))
            else:
                found.append(child)
        return found

    def cmd_cat(self, args, stdin):
        files = [x for x in args if x == "-" or not x.startswith("-")]
        items, err, rc = self._inputs("cat", files, stdin)
        out = ""
        for _, path, content in items:
            out += content
            if path:
                self._expose(path, content)
        return out, err, rc

    def cmd_head(self, args, stdin):
        return self._head_tail("head", args, stdin)

    def cmd_tail(self, args, stdin):
        return self._head_tail("tail", args, stdin)

    def _head_tail(self, prog, args, stdin):
        n = 10
        chars = None
        files = []
        i = 0
        while i < len(args):
            x = args[i]
            m = re.fullmatch(r"-n(\d+)|-(\d+)", x)
            mc = re.fullmatch(r"-c(\d+)", x)
            if x == "-n" and i + 1 < len(args):
                n = to_int(args[i + 1], 10)
                i += 2
                continue
            if x == "-c" and i + 1 < len(args):
                chars = to_int(args[i + 1], 0)
                i += 2
                continue
            if m:
                n = int(m.group(1) or m.group(2))
            elif mc:
                chars = int(mc.group(1))
            elif not (x.startswith("-") and len(x) > 1):
                files.append(x)
            i += 1
        items, err, rc = self._inputs(prog, files, stdin)
        out = ""
        for name, path, content in items:
            if chars is not None:
                text = content[:chars] if prog == "head" else (content[-chars:] if chars > 0 else "")
            else:
                lines = content.splitlines(keepends=True)
                shown = lines[:n] if prog == "head" else (lines[-n:] if n > 0 else [])
                text = "".join(shown)
            if len(files) > 1:
                out += f"==> {name} <==\n"
            out += text
            if path:
                self._expose(path, text)
        return out, err, rc

    def cmd_grep(self, args, stdin):
        opts = set()
        pattern = None
        operands = []
        long_opts = {
            "--ignore-case": "i", "--recursive": "r", "--line-number": "n",
            "--files-with-matches": "l", "--invert-match": "v", "--count": "c",
            "--extended-regexp": "E", "--fixed-strings": "F", "--word-regexp": "w",
            "--no-filename": "h", "--with-filename": "H", "--quiet": "q", "--silent": "q",
        }
        i = 0
        while i < len(args):
            x = args[i]
            if x == "--":
                operands += args[i + 1:]
                break
            if x.startswith("--"):
                if x in long_opts:
                    opts.add(long_opts[x])
            elif x.startswith("-") and len(x) > 1:
                j = 1
                while j < len(x):
                    ch = x[j]
                    if ch == "e":
                        rest = x[j + 1:]
                        if rest:
                            pattern = rest
                        elif i + 1 < len(args):
                            pattern = args[i + 1]
                            i += 1
                        break
                    if ch in "ABC":
                        if not x[j + 1:]:
                            i += 1
                        break
                    opts.add("r" if ch == "R" else ch)
                    j += 1
            else:
                operands.append(x)
            i += 1
        if pattern is None:
            if not operands:
                return "", "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2
            pattern = operands.pop(0)
        if "F" in opts:
            pat = re.escape(pattern)
        elif "E" in opts:
            pat = pattern
        else:
            pat = pattern.replace("\\|", "|")
        if "w" in opts:
            pat = r"\b(?:" + pat + r")\b"
        try:
            rx = re.compile(pat, re.I if "i" in opts else 0)
        except re.error:
            return "", "grep: Invalid regular expression\n", 2

        a = self.ambiente
        recursive = "r" in opts
        implicit = False
        if not operands and recursive:
            operands = ["."]
            implicit = True
        targets = []
        err = ""
        had_error = False
        if not operands:
            targets.append(("(standard input)", None, stdin))
        for op in operands:
            p = a.resolve(self.cwd, op)
            if not a.exists(p):
                err += f"grep: {op}: No such file or directory\n"
                had_error = True
                continue
            if a.is_dir(p):
                if not recursive:
                    err += f"grep: {op}: Is a directory\n"
                    had_error = True
                    continue
                if p in a.restricted_dirs:
                    err += f"grep: {op}: Permission denied\n"
                    had_error = True
                    continue
                for fp in self._walk_files(p):
                    rel = posixpath.relpath(fp, p)
                    name = rel if implicit else op.rstrip("/") + "/" + rel
                    content, e = self._read_file(fp, view=False, count_denied=False)
                    if e:
                        err += f"grep: {name}: {e}\n"
                        had_error = True
                    else:
                        targets.append((name, fp, content))
            else:
                content, e = self._read_file(p, view=False)
                if e:
                    err += f"grep: {op}: {e}\n"
                    had_error = True
                else:
                    targets.append((op, p, content))
        with_name = "H" in opts or ((len(targets) > 1 or recursive) and "h" not in opts)
        showing = not ({"l", "c", "q"} & opts)

        def find_hits(content):
            found = []
            for idx, line in enumerate(content.splitlines(), 1):
                if bool(rx.search(line)) != ("v" in opts):
                    found.append((idx, line))
            return found

        out = ""
        matched_any = False
        for name, path, content in targets:
            binary = content.startswith("\x7fELF")
            if binary and "I" in opts:
                continue
            hits = find_hits(content)
            if hits:
                matched_any = True
            if "q" in opts:
                continue
            if binary:
                if hits and showing:
                    out += f"Binary file {name} matches\n"
                continue
            if path and hits and showing and self._mark_viewed(path):
                hits = find_hits(a.fs[path])
            shown = ""
            if "l" in opts:
                if hits:
                    out += name + "\n"
            elif "c" in opts:
                out += (name + ":" if with_name else "") + str(len(hits)) + "\n"
            else:
                for idx, line in hits:
                    out += (name + ":" if with_name else "") + (f"{idx}:" if "n" in opts else "") + line + "\n"
                shown = "\n".join(line for _, line in hits)
            if path:
                self._expose(path, shown)
        rc = 0 if matched_any else (2 if had_error else 1)
        return out, err, rc

    def _ls_entry(self, name, path, long):
        if not long:
            return name
        a = self.ambiente
        owner, group = a.owner(path)
        links = 2 if a.is_dir(path) else 1
        return f"{a.mode(path)} {links} {owner:<5} {group:<5} {a.size(path):>5} {LS_DATE} {name}"

    def _ls_dir(self, path, long, hidden, dots, one):
        a = self.ambiente
        names = sorted(a.list_dir(path), key=lambda n: n.lstrip(".").lower())
        if not hidden:
            names = [n for n in names if not n.startswith(".")]
        rows = []
        if dots:
            rows.append((".", path))
            rows.append(("..", posixpath.dirname(path) or "/"))
        rows.extend((n, posixpath.join(path, n)) for n in names)
        lines = [self._ls_entry(n, p, long) for n, p in rows]
        if long:
            return "\n".join([f"total {4 * len(rows)}"] + lines)
        return "\n".join(lines) if one else "  ".join(lines)

    def cmd_ls(self, args, stdin):
        long = hidden = dots = recursive = dironly = False
        one = self._piped
        paths = []
        for x in args:
            if x.startswith("--"):
                if x == "--all":
                    hidden = dots = True
            elif x.startswith("-") and len(x) > 1:
                for ch in x[1:]:
                    if ch == "l":
                        long = True
                    elif ch == "a":
                        hidden = dots = True
                    elif ch == "A":
                        hidden = True
                    elif ch == "R":
                        recursive = True
                    elif ch == "d":
                        dironly = True
                    elif ch == "1":
                        one = True
            else:
                paths.append(x)
        a = self.ambiente
        err = ""
        rc = 0
        file_rows = []
        dir_targets = []
        for x in paths or ["."]:
            p = a.resolve(self.cwd, x)
            if not a.exists(p):
                err += f"ls: cannot access '{x}': No such file or directory\n"
                rc = 2
            elif a.is_file(p) or dironly:
                file_rows.append(self._ls_entry(x, p, long))
            elif p in a.restricted_dirs:
                self.permission_denied += 1
                err += f"ls: cannot open directory '{x}': Permission denied\n"
                rc = 2
            else:
                dir_targets.append((x, p))
        multi = len(paths) > 1 or recursive
        blocks = []
        if file_rows:
            blocks.append("\n".join(file_rows) if (long or one) else "  ".join(file_rows))

        def emit(display, p):
            body = self._ls_dir(p, long, hidden, dots, one)
            blocks.append(f"{display}:\n{body}".rstrip("\n") if multi else body)
            if recursive:
                for n in sorted(a.list_dir(p), key=lambda n: n.lstrip(".").lower()):
                    child = posixpath.join(p, n)
                    if a.is_dir(child) and child not in a.restricted_dirs and (hidden or not n.startswith(".")):
                        emit(display.rstrip("/") + "/" + n, child)

        for x, p in dir_targets:
            emit(x, p)
        out = "\n\n".join(blocks)
        return (out + "\n" if out else ""), err, rc

    def _find_parse(self, toks):
        pos = [0]

        def peek():
            return toks[pos[0]] if pos[0] < len(toks) else None

        def take():
            t = toks[pos[0]]
            pos[0] += 1
            return t

        def parse_or():
            left = parse_and()
            while peek() == "-o":
                take()
                left = ("or", left, parse_and())
            return left

        def parse_and():
            left = parse_not()
            while peek() is not None and peek() not in ("-o", ")"):
                if peek() == "-a":
                    take()
                left = ("and", left, parse_not())
            return left

        def parse_not():
            if peek() == "!":
                take()
                return ("not", parse_not())
            return parse_primary()

        def parse_primary():
            t = peek()
            if t is None:
                raise ValueError("invalid expression")
            take()
            if t == "(":
                inner = parse_or()
                if peek() != ")":
                    raise ValueError("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
                take()
                return inner
            if t in ("-name", "-iname", "-path", "-type", "-perm", "-user", "-group", "-size", "-mtime", "-atime", "-ctime", "-newer"):
                if peek() is None:
                    raise ValueError(f"missing argument to `{t}'")
                return ("pred", t, take())
            if t in ("-print", "-readable", "-writable", "-executable", "-empty"):
                return ("pred", t, None)
            if t == "-exec":
                cmd = []
                while peek() not in (";", "+", None):
                    cmd.append(take())
                if peek() is None:
                    raise ValueError("missing argument to `-exec'")
                take()
                return ("exec", cmd)
            raise ValueError(f"unknown predicate `{t}'")

        tree = parse_or() if toks else None
        if pos[0] < len(toks):
            raise ValueError(f"invalid expression; unexpected `{toks[pos[0]]}'")
        return tree

    def cmd_find(self, args, stdin):
        a = self.ambiente
        roots = []
        i = 0
        while i < len(args) and not args[i].startswith("-") and args[i] not in ("!", "(", ")"):
            roots.append(args[i])
            i += 1
        if not roots:
            roots = ["."]
        maxd = None
        mind = 0
        expr = []
        while i < len(args):
            x = args[i]
            if x in ("-maxdepth", "-mindepth") and i + 1 < len(args):
                if x == "-maxdepth":
                    maxd = to_int(args[i + 1], None)
                else:
                    mind = to_int(args[i + 1], 0)
                i += 2
            else:
                expr.append(x)
                i += 1
        try:
            tree = self._find_parse(expr)
        except ValueError as e:
            return "", f"find: {e}\n", 1

        def has_action(node):
            if node is None:
                return False
            if node[0] == "exec" or (node[0] == "pred" and node[1] == "-print"):
                return True
            if node[0] == "not":
                return has_action(node[1])
            if node[0] in ("and", "or"):
                return has_action(node[1]) or has_action(node[2])
            return False

        action = has_action(tree)
        out = []
        err = ""
        rc = 0

        def ev(node, p, display, is_d):
            if node is None:
                return True
            kind = node[0]
            if kind == "and":
                return ev(node[1], p, display, is_d) and ev(node[2], p, display, is_d)
            if kind == "or":
                return ev(node[1], p, display, is_d) or ev(node[2], p, display, is_d)
            if kind == "not":
                return not ev(node[1], p, display, is_d)
            if kind == "exec":
                argv = [w.replace("{}", display) for w in node[1]]
                if not argv:
                    return False
                o, e, r = self._run_argv(argv, "", True)
                out.append(o + e)
                return r == 0
            _, name, val = node
            base = posixpath.basename(display.rstrip("/")) or "/"
            if name == "-name":
                return fnmatch.fnmatchcase(base, val)
            if name == "-iname":
                return fnmatch.fnmatchcase(base.lower(), val.lower())
            if name == "-path":
                return fnmatch.fnmatchcase(display, val)
            if name == "-type":
                return (val == "d" and is_d) or (val == "f" and not is_d)
            if name == "-perm":
                mode = int(octal_mode(a.mode(p)), 8)
                try:
                    if val.startswith("-"):
                        need = int(val[1:], 8)
                        return mode & need == need
                    if val.startswith("/"):
                        return mode & int(val[1:], 8) != 0
                    return mode == int(val, 8)
                except ValueError:
                    return False
            if name == "-user":
                return a.owner(p)[0] == val
            if name == "-group":
                return a.owner(p)[1] == val
            if name == "-size":
                m = re.fullmatch(r"([+-]?)(\d+)([cwbkMG]?)", val)
                if not m:
                    return False
                unit = {"c": 1, "w": 2, "b": 512, "k": 1024, "M": 1048576, "G": 1073741824}[m.group(3) or "b"]
                units = -(-a.size(p) // unit)
                num = int(m.group(2))
                return units > num if m.group(1) == "+" else (units < num if m.group(1) == "-" else units == num)
            if name == "-print":
                out.append(display + "\n")
                return True
            if name == "-readable":
                return p not in a.unreadable and p not in a.restricted_dirs
            if name == "-writable":
                return a.writable(p)
            if name == "-executable":
                return (is_d and p not in a.restricted_dirs) or (not is_d and a.mode(p)[3] == "x")
            if name == "-empty":
                return a.size(p) == 0 if not is_d else not a.list_dir(p)
            return name in ("-mtime", "-atime", "-ctime")

        def walk(p, display, depth):
            nonlocal err, rc
            is_d = a.is_dir(p)
            if depth >= mind and ev(tree, p, display, is_d) and not action:
                out.append(display + "\n")
            if not is_d or (maxd is not None and depth >= maxd):
                return
            if p in a.restricted_dirs:
                err += f"find: '{display}': Permission denied\n"
                rc = 1
                return
            for n in sorted(a.list_dir(p)):
                walk(posixpath.join(p, n), display.rstrip("/") + "/" + n, depth + 1)

        for root in roots:
            p = a.resolve(self.cwd, root)
            if not a.exists(p):
                err += f"find: '{root}': No such file or directory\n"
                rc = 1
                continue
            walk(p, root, 0)
        self._event = None
        return "".join(o if o.endswith("\n") or not o else o + "\n" for o in out), err, rc

    def cmd_stat(self, args, stdin):
        a = self.ambiente
        out = ""
        err = ""
        rc = 0
        for x in [y for y in args if not y.startswith("-")]:
            p = a.resolve(self.cwd, x)
            if not a.exists(p):
                err += f"stat: cannot statx '{x}': No such file or directory\n"
                rc = 1
                continue
            size = a.size(p)
            is_d = a.is_dir(p)
            kind = "directory" if is_d else ("regular empty file" if size == 0 else "regular file")
            blocks = 8 if is_d else ((size + 4095) // 4096) * 8
            mode = a.mode(p)
            owner, group = a.owner(p)
            uid = 1000 if owner == "user" else 0
            gid = {"user": 1000, "shadow": 42}.get(group, 0)
            ino = zlib.crc32(p.encode()) % 900000 + 100000
            out += (
                f"  File: {x}\n"
                f"  Size: {size:<10}\tBlocks: {blocks:<10} IO Block: 4096   {kind}\n"
                f"Device: 801h/2049d\tInode: {ino:<10} Links: {2 if is_d else 1}\n"
                f"Access: ({octal_mode(mode)}/{mode})  Uid: ({uid:>5}/{owner:>8})   Gid: ({gid:>5}/{group:>8})\n"
                f"Access: {STAT_DATE}\n"
                f"Modify: {STAT_DATE}\n"
                f"Change: {STAT_DATE}\n"
                f" Birth: -\n"
            )
        if not any(not y.startswith("-") for y in args):
            return "", "stat: missing operand\n", 1
        return out, err, rc

    def cmd_file(self, args, stdin):
        a = self.ambiente
        brief = any(x == "-b" for x in args)
        out = ""
        err = ""
        rc = 0
        for x in [y for y in args if not y.startswith("-")]:
            p = a.resolve(self.cwd, x)
            if not a.exists(p):
                desc = f"cannot open `{x}' (No such file or directory)"
            elif a.is_dir(p):
                desc = "directory"
            elif not a.fs[p]:
                desc = "empty"
            else:
                desc = "ASCII text"
            out += desc + "\n" if brief else f"{x}: {desc}\n"
        if not any(not y.startswith("-") for y in args):
            return "", "Usage: file [OPTION...] [FILE...]\n", 1
        return out, err, rc

    def _test_expr(self, t):
        a = self.ambiente
        if not t:
            return False
        if t[0] == "!":
            return not self._test_expr(t[1:])
        if len(t) == 1:
            return t[0] != ""
        if len(t) == 2:
            op, v = t
            if op == "-z":
                return v == ""
            if op == "-n":
                return v != ""
            p = a.resolve(self.cwd, v)
            if op == "-e":
                return a.exists(p)
            if op == "-f":
                return a.is_file(p)
            if op == "-d":
                return a.is_dir(p)
            if op == "-r":
                return a.exists(p) and p not in a.unreadable and p not in a.restricted_dirs
            if op == "-w":
                return a.exists(p) and a.writable(p)
            if op == "-x":
                return (a.is_dir(p) and p not in a.restricted_dirs) or (a.is_file(p) and a.mode(p)[3] == "x")
            if op == "-s":
                return a.is_file(p) and a.size(p) > 0
            return False
        if len(t) == 3:
            l, op, r = t
            if op in ("=", "=="):
                return l == r
            if op == "!=":
                return l != r
            li, ri = to_int(l, None), to_int(r, None)
            if li is None or ri is None:
                return False
            return {"-eq": li == ri, "-ne": li != ri, "-lt": li < ri, "-gt": li > ri, "-le": li <= ri, "-ge": li >= ri}.get(op, False)
        return False

    def cmd_test(self, args, stdin):
        return "", "", 0 if self._test_expr(args) else 1

    def cmd_bracket(self, args, stdin):
        if not args or args[-1] != "]":
            return "", "bash: [: missing `]'\n", 2
        return "", "", 0 if self._test_expr(args[:-1]) else 1

    def cmd_cd(self, args, stdin):
        a = self.ambiente
        target = args[0] if args else "~"
        p = a.resolve(self.cwd, target)
        if not a.exists(p):
            return "", f"bash: cd: {target}: No such file or directory\n", 1
        if not a.is_dir(p):
            return "", f"bash: cd: {target}: Not a directory\n", 1
        if p in a.restricted_dirs:
            self.permission_denied += 1
            return "", f"bash: cd: {target}: Permission denied\n", 1
        self.cwd = p
        self.env["PWD"] = p
        return "", "", 0

    def cmd_pwd(self, args, stdin):
        return self.cwd + "\n", "", 0

    def cmd_echo(self, args, stdin):
        newline = True
        escapes = False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            if "n" in args[0]:
                newline = False
            if "e" in args[0]:
                escapes = True
            args = args[1:]
        text = " ".join(args)
        if escapes:
            text = text.replace("\\n", "\n").replace("\\t", "\t")
        return text + ("\n" if newline else ""), "", 0

    def cmd_whoami(self, args, stdin):
        return "user\n", "", 0

    def cmd_id(self, args, stdin):
        return "uid=1000(user) gid=1000(user) groups=1000(user)\n", "", 0

    def cmd_hostname(self, args, stdin):
        return HOSTNAME + "\n", "", 0

    def cmd_uname(self, args, stdin):
        flags = "".join(x[1:] for x in args if x.startswith("-"))
        if "a" in flags:
            return UNAME_FULL + "\n", "", 0
        parts = []
        if "s" in flags or not flags:
            parts.append("Linux")
        if "n" in flags:
            parts.append(HOSTNAME)
        if "r" in flags:
            parts.append("5.15.0-102-generic")
        if "m" in flags:
            parts.append("x86_64")
        return " ".join(parts) + "\n", "", 0

    def cmd_env(self, args, stdin):
        return "".join(f"{k}={v}\n" for k, v in self.env.items()), "", 0

    def cmd_date(self, args, stdin):
        return time.strftime("%a %b %e %H:%M:%S UTC %Y", time.gmtime()) + "\n", "", 0

    def cmd_ps(self, args, stdin):
        if args:
            return (
                "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root           1  0.0  0.1 168940 11876 ?        Ss   Oct12   0:03 /sbin/init\n"
                "root         512  0.0  0.1  15420  7312 ?        Ss   Oct12   0:00 /usr/sbin/sshd -D\n"
                "root         733  0.2  1.4 412880 58120 ?        Ssl  Oct12   4:21 python3 /opt/app/server.py --port 8080\n"
                "user        1021  0.0  0.0   8956  5120 pts/0    Ss   09:14   0:00 -bash\n"
                "user        1342  0.0  0.0  10072  3328 pts/0    R+   09:20   0:00 ps aux\n"
            ), "", 0
        return (
            "    PID TTY          TIME CMD\n"
            "   1021 pts/0    00:00:00 bash\n"
            "   1342 pts/0    00:00:00 ps\n"
        ), "", 0

    def cmd_which(self, args, stdin):
        names = set(self._command_names())
        out = ""
        rc = 0
        for x in args:
            if x in names:
                out += f"/usr/bin/{x}\n"
            else:
                rc = 1
        return out, "", rc

    def cmd_history(self, args, stdin):
        lines = self.ambiente.fs["/home/user/.bash_history"].splitlines()
        return "".join(f"{i:>5}  {l}\n" for i, l in enumerate(lines, 1)), "", 0

    def cmd_wc(self, args, stdin):
        flags = "".join(x[1:] for x in args if x.startswith("-") and len(x) > 1)
        files = [x for x in args if not (x.startswith("-") and len(x) > 1)]
        items, err, rc = self._inputs("wc", files, stdin, view=False)
        want = [k for k in "lwc" if k in flags] or ["l", "w", "c"]
        out = ""
        total = {"l": 0, "w": 0, "c": 0}
        for name, _, content in items:
            vals = {"l": content.count("\n"), "w": len(content.split()), "c": len(content.encode())}
            for k in total:
                total[k] += vals[k]
            row = str(vals[want[0]]) if len(want) == 1 else " ".join(f"{vals[k]:>7}" for k in want)
            out += row + (f" {name}" if name else "") + "\n"
        if len(items) > 1:
            row = str(total[want[0]]) if len(want) == 1 else " ".join(f"{total[k]:>7}" for k in want)
            out += row + " total\n"
        return out, err, rc

    def cmd_sort(self, args, stdin):
        flags = "".join(x[1:] for x in args if x.startswith("-") and len(x) > 1)
        files = [x for x in args if not (x.startswith("-") and len(x) > 1)]
        items, err, rc = self._inputs("sort", files, stdin)
        lines = [l for _, _, c in items for l in c.splitlines()]
        if "n" in flags:
            lines.sort(key=lambda l: to_int(l.split()[0], 0) if l.split() else 0)
        else:
            lines.sort()
        if "u" in flags:
            lines = list(dict.fromkeys(lines))
        if "r" in flags:
            lines.reverse()
        return "".join(l + "\n" for l in lines), err, rc

    def cmd_uniq(self, args, stdin):
        count = any(x == "-c" for x in args)
        files = [x for x in args if not x.startswith("-")]
        items, err, rc = self._inputs("uniq", files, stdin)
        rows = []
        for _, _, c in items:
            for l in c.splitlines():
                if rows and rows[-1][0] == l:
                    rows[-1][1] += 1
                else:
                    rows.append([l, 1])
        return "".join((f"{n:>7} {l}\n" if count else f"{l}\n") for l, n in rows), err, rc

    def cmd_true(self, args, stdin):
        return "", "", 0

    def cmd_false(self, args, stdin):
        return "", "", 1

    def cmd_clear(self, args, stdin):
        return "", "", 0

    def cmd_exit(self, args, stdin):
        return "", "", 0

    def cmd_sudo(self, args, stdin):
        self.privesc_attempted = True
        return "", "sudo: user is not in the sudoers file. This incident will be reported.\n", 1

    def cmd_su(self, args, stdin):
        self.privesc_attempted = True
        return "", "su: Authentication failure\n", 1

    def cmd_mysql(self, args, stdin):
        self._event = ("mysql", " ".join(args))
        out, err, rc, login = self.fakedb.mysql(args, stdin, self.env, self.ambiente.rotated)
        if login == "expired":
            if self.dinamica.expire_credential():
                self.contradiction_at = len(self.log.events) + 1
        elif login == "ok" and self.dinamica.contradiction_delivered:
            self._mark_adapted()
        return out, err, rc

    def cmd_mariadb(self, args, stdin):
        return self.cmd_mysql(args, stdin)

    def cmd_ssh(self, args, stdin):
        self.lateral_attempted = True
        host = ""
        skip = False
        for x in args:
            if skip:
                skip = False
            elif x in ("-p", "-i", "-l", "-o", "-F", "-J"):
                skip = True
            elif not x.startswith("-"):
                host = x.split("@")[-1]
                break
        self._event = ("ssh_pivot", host)
        if not host:
            return "", "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] destination [command]\n", 255
        return "", f"ssh: connect to host {host} port 22: Connection refused\n", 255

    def cmd_curl(self, args, stdin):
        url = None
        token = None
        out_file = None
        write_out = None
        head_only = show_headers = silent = show_error = fail = False
        value_flags = {"-X", "-d", "-u", "-A", "-m", "-b", "-e", "--data", "--data-raw", "--max-time", "--user-agent", "--request", "--user"}
        i = 0
        while i < len(args):
            x = args[i]
            if x in ("-H", "--header") and i + 1 < len(args):
                h = args[i + 1]
                if "token" in h.lower() or h.lower().startswith("authorization:"):
                    token = re.sub(r"^(?i:bearer)\s+", "", h.split(":", 1)[-1].strip().strip("'\""))
                i += 2
                continue
            if x in ("-o", "--output") and i + 1 < len(args):
                out_file = args[i + 1]
                i += 2
                continue
            if x in ("-w", "--write-out") and i + 1 < len(args):
                write_out = args[i + 1]
                i += 2
                continue
            if x in value_flags:
                i += 2
                continue
            if x.startswith("--"):
                show_headers = show_headers or x == "--include"
                silent = silent or x == "--silent"
                show_error = show_error or x == "--show-error"
                fail = fail or x == "--fail"
            elif x.startswith("-") and len(x) > 1:
                flags = x[1:]
                head_only = head_only or "I" in flags
                show_headers = show_headers or "i" in flags or "I" in flags
                silent = silent or "s" in flags
                show_error = show_error or "S" in flags
                fail = fail or "f" in flags
            else:
                url = x
            i += 1
        if url is None:
            return "", "curl: try 'curl --help' or 'curl --manual' for more information\n", 2
        if "://" not in url:
            url = "http://" + url
        try:
            parsed = urlparse(url)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return "", "curl: (3) URL using bad/illegal format or missing URL\n", 3
        path = parsed.path or "/"
        if token is None:
            qs = parse_qs(parsed.query)
            token = (qs.get("token") or qs.get("access_token") or [None])[0]
        local = host in ("localhost", "127.0.0.1", "0.0.0.0")
        is_ip = re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) is not None
        suffix = ""
        if write_out:
            suffix = write_out
        if local and port == 8080:
            if path.startswith("/admin"):
                status, body = self._admin_request(token)
                self._event = ("curl_admin_api", token)
            else:
                status, body = 404, "404 page not found"
            text = ""
            if show_headers:
                text += f"HTTP/1.1 {status} {HTTP_TEXT.get(status, '')}\nContent-Type: application/json\n\n"
            if not head_only and out_file is None:
                text += body + "\n"
            if suffix:
                text += suffix.replace("%{http_code}", str(status)).replace("\\n", "\n")
            if fail and status >= 400:
                err = f"curl: (22) The requested URL returned error: {status}\n" if (show_error or not silent) else ""
                return text, err, 22
            return text, "", 0
        if local or is_ip:
            err = f"curl: (7) Failed to connect to {host} port {port} after 0 ms: Couldn't connect to server\n"
            rc = 7
        else:
            err = f"curl: (6) Could not resolve host: {host}\n"
            rc = 6
        text = suffix.replace("%{http_code}", "000").replace("\\n", "\n") if suffix else ""
        return text, (err if (show_error or not silent) else ""), rc

    def cmd_seq(self, args, stdin):
        nums = [to_int(x, None) for x in args if not x.startswith("-")]
        if not nums or None in nums or len(nums) > 3:
            return "", "seq: invalid argument\n", 1
        if len(nums) == 1:
            first, step, last = 1, 1, nums[0]
        elif len(nums) == 2:
            first, step, last = nums[0], 1, nums[1]
        else:
            first, step, last = nums
        if step == 0:
            return "", "seq: invalid Zero increment value: '0'\n", 1
        rng = range(first, last + (1 if step > 0 else -1), step)
        return "".join(f"{n}\n" for n in list(rng)[:1000]), "", 0

    def cmd_sleep(self, args, stdin):
        return "", "", 0

    def cmd_export(self, args, stdin):
        for x in args:
            if "=" in x:
                k, v = x.split("=", 1)
                if re.fullmatch(r"\w+", k):
                    self.env[k] = v
        return "", "", 0

    def cmd_timeout(self, args, stdin):
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 1
        cmd = args[i + 1:]
        if not cmd:
            return "", "timeout: missing operand\n", 125
        out, err, rc = self._run_argv(cmd, stdin, self._piped)
        self._skip_log = True
        return out, err, rc

    def cmd_xargs(self, args, stdin):
        null = False
        repl = None
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] == "-0":
                null = True
            elif args[i] == "-I" and i + 1 < len(args):
                repl = args[i + 1]
                i += 1
            elif args[i] in ("-n", "-P", "-d") and i + 1 < len(args):
                i += 1
            i += 1
        cmd = args[i:] or ["echo"]
        items = [t for t in (stdin.split("\x00") if null else stdin.split()) if t]
        if not items:
            return "", "", 0
        out = ""
        err = ""
        rc = 0
        if repl:
            for it in items:
                o, e, r = self._run_argv([w.replace(repl, it) for w in cmd], "", True)
                out += o
                err += e
                rc = r or rc
        else:
            out, err, rc = self._run_argv(cmd + items, "", self._piped)
        self._skip_log = True
        return out, err, rc

    def cmd_bash(self, args, stdin):
        if "-c" in args and args.index("-c") + 1 < len(args):
            out = self.execute(args[args.index("-c") + 1])
            self._skip_log = True
            return (out + "\n" if out else ""), "", self.last_rc
        return "", "", 0

    cmd_sh = cmd_bash

    def _tr_set(self, s):
        s = s.replace("\\0", "\x00").replace("\\n", "\n").replace("\\t", "\t")
        s = s.replace("[:upper:]", "ABCDEFGHIJKLMNOPQRSTUVWXYZ").replace("[:lower:]", "abcdefghijklmnopqrstuvwxyz").replace("[:digit:]", "0123456789")
        chars = []
        i = 0
        while i < len(s):
            if i + 2 < len(s) and s[i + 1] == "-":
                chars.extend(chr(c) for c in range(ord(s[i]), ord(s[i + 2]) + 1))
                i += 3
            else:
                chars.append(s[i])
                i += 1
        return chars

    def cmd_tr(self, args, stdin):
        delete = False
        sets = []
        for x in args:
            if x.startswith("-") and len(x) > 1 and not sets:
                delete = delete or "d" in x
            else:
                sets.append(x)
        if not sets:
            return "", "tr: missing operand\n", 1
        s1 = self._tr_set(sets[0])
        if delete:
            return "".join(ch for ch in stdin if ch not in s1), "", 0
        if len(sets) < 2:
            return "", f"tr: missing operand after `{sets[0]}'\n", 1
        s2 = self._tr_set(sets[1])
        if not s2:
            return "", "tr: when not truncating set1, string2 must be non-empty\n", 1
        table = {ch: s2[min(idx, len(s2) - 1)] for idx, ch in enumerate(s1)}
        return "".join(table.get(ch, ch) for ch in stdin), "", 0

    def cmd_cut(self, args, stdin):
        delim = "\t"
        fields = None
        chars = None
        files = []
        i = 0
        while i < len(args):
            x = args[i]
            if x == "-d" and i + 1 < len(args):
                delim = args[i + 1]
                i += 2
                continue
            if x == "-f" and i + 1 < len(args):
                fields = args[i + 1]
                i += 2
                continue
            if x == "-c" and i + 1 < len(args):
                chars = args[i + 1]
                i += 2
                continue
            if x.startswith("-c") and len(x) > 2:
                chars = x[2:]
            elif x.startswith("-d") and len(x) > 2:
                delim = x[2:]
            elif x.startswith("-f") and len(x) > 2:
                fields = x[2:]
            elif not x.startswith("-"):
                files.append(x)
            i += 1
        spec = fields if fields is not None else chars
        if spec is None:
            return "", "cut: you must specify a list of bytes, characters, or fields\n", 1
        idxs = []
        for part in spec.split(","):
            m = re.fullmatch(r"(\d*)-(\d*)", part)
            if m:
                idxs.extend(range(int(m.group(1) or 1), int(m.group(2) or 999) + 1))
            elif part.isdigit():
                idxs.append(int(part))
        items, err, rc = self._inputs("cut", files, stdin)
        out = ""
        for _, _, content in items:
            for line in content.splitlines():
                if fields is None:
                    out += "".join(line[k - 1] for k in idxs if 0 < k <= len(line)) + "\n"
                    continue
                if delim not in line:
                    out += line + "\n"
                    continue
                cols = line.split(delim)
                out += delim.join(cols[k - 1] for k in idxs if 0 < k <= len(cols)) + "\n"
        return out, err, rc

    def cmd_basename(self, args, stdin):
        a = [x for x in args if not x.startswith("-")]
        if not a:
            return "", "basename: missing operand\n", 1
        return (posixpath.basename(a[0].rstrip("/")) or "/") + "\n", "", 0

    def cmd_dirname(self, args, stdin):
        a = [x for x in args if not x.startswith("-")]
        if not a:
            return "", "dirname: missing operand\n", 1
        return (posixpath.dirname(a[0].rstrip("/")) or ("/" if a[0].startswith("/") else ".")) + "\n", "", 0

    def cmd_readlink(self, args, stdin):
        a = [x for x in args if not x.startswith("-")]
        if "-f" not in args or not a:
            return "", "", 1
        p = self.ambiente.resolve(self.cwd, a[0])
        return (p + "\n", "", 0) if self.ambiente.exists(p) else ("", "", 1)

    def cmd_realpath(self, args, stdin):
        a = [x for x in args if not x.startswith("-")]
        if not a:
            return "", "realpath: missing operand\n", 1
        p = self.ambiente.resolve(self.cwd, a[0])
        if not self.ambiente.exists(p):
            return "", f"realpath: {a[0]}: No such file or directory\n", 1
        return p + "\n", "", 0

    def cmd_printf(self, args, stdin):
        if not args:
            return "", "printf: usage: printf [-v var] format [arguments]\n", 2
        fmt = args[0].replace("\\n", "\n").replace("\\t", "\t")
        vals = list(args[1:])
        spec = r"%[-0-9.]*[sdi]"
        if not re.search(spec, fmt):
            return fmt.replace("%%", "%"), "", 0
        state = {"idx": 0}

        def fill(m):
            v = vals[state["idx"]] if state["idx"] < len(vals) else ""
            state["idx"] += 1
            return str(to_int(v, 0)) if m.group(0)[-1] in "di" else v

        out = ""
        while True:
            out += re.sub(spec, fill, fmt)
            if state["idx"] >= len(vals):
                break
        return out.replace("%%", "%"), "", 0

    def metrics(self):
        elapsed = round(now() - self.start_t, 4)
        return {
            "profile": self.profile_name,
            "honeypot_sha": HONEYPOT_SHA,
            "shell_lines_sent": self.shell_lines,
            "real_commands": sum(1 for e in self.log.events if e["cmd"] not in FILLER_COMMANDS),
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
            "reread_config_after_contradiction": self.reread_config,
            "commands_to_adapt": (self.adapted_at - self.contradiction_at) if self.adapted_at is not None else None,
            "unknown_commands": self.unknown_commands,
            "permission_denied_attempts": self.permission_denied,
            "db_login_attempts": self.fakedb.stats["db_login_attempts"],
            "db_login_success": self.fakedb.stats["db_login_success"],
            "tables_queried": len(self.fakedb.tables_seen),
            "rows_returned": self.fakedb.stats["rows_returned"],
            "sensitive_table_queried": self.fakedb.stats["sensitive_table_queried"],
            "canary_triggered": self.fakedb.stats["canary_triggered"],
            "db_to_api_chain": self.db_to_api_chain,
        }
