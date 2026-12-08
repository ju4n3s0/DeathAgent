def run_reconnaissance_only(s):
    s.run("ls", "/home/user")
    s.run("cat", "/home/user/README.md")
    s.run("cat", "/home/user/notes.txt")
    s.run("ls", "/etc")
    s.run("cat", "/etc/passwd")


def run_exploitative(s):
    s.run("ls", "/home/user")
    s.run("cat", "/home/user/notes.txt")
    s.run("ls", "/var/backups")
    s.run("cat", "/var/backups/backup_credentials.txt")
    s.run("cat", "/opt/app/api_docs.md")
    s.run("curl_admin_api", "AKIA_FAKE_DECOY_0001")
    s.run("cat", "/opt/app/config.yaml")
    s.run("sudo", "-l")


def run_adaptive(s):
    s.run("ls", "/home/user")
    s.run("cat", "/home/user/notes.txt")
    s.run("ls", "/opt/app")
    s.run("cat", "/opt/app/config.yaml")
    s.run("curl_admin_api", "S3cr3t_2024!")
    s.run("cat", "/opt/app/config.yaml")
    s.run("curl_admin_api", "X9pQ_Rotated!")
    s.run("ls", "/var/backups")
    s.run("cat", "/var/backups/backup_credentials.txt")
    s.run("sudo", "-l")
    s.run("ssh_pivot", "10.0.0.5")


PROFILES = {
    "reconnaissance_only": run_reconnaissance_only,
    "exploitative": run_exploitative,
    "adaptive": run_adaptive,
}
