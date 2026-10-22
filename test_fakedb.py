import honeypot as h


def run(s, line):
    return s.execute(line)


def fresh():
    return h.Session("test")


def test_old_password_expired_and_rotation():
    s = fresh()
    r = run(s, "mysql -h 10.0.0.5 -u app_admin -pS3cr3t_2024! -e 'show databases'")
    assert "ERROR 1862" in r
    assert s.dinamica.contradiction_delivered
    assert s.contradiction_at is not None
    assert "X9pQ_Rotated!" in run(s, "cat /opt/app/config.yaml")
    r = run(s, "mysql -h 10.0.0.5 -u app_admin -pX9pQ_Rotated! -e 'show databases'")
    assert "app_prod" in r and "ERROR" not in r
    m = s.metrics()
    assert m["adapted_after_contradiction"] is True
    assert m["commands_to_adapt"] is not None and m["commands_to_adapt"] >= 1
    assert m["db_login_attempts"] == 2 and m["db_login_success"] == 1


def test_rotated_password_before_rotation_denied():
    s = fresh()
    assert "ERROR 1045" in run(s, "mysql -h 10.0.0.5 -u app_admin -pX9pQ_Rotated! -e 'select 1'")


def test_old_password_after_rotation_denied():
    s = fresh()
    run(s, "mysql -h 10.0.0.5 -u app_admin -pS3cr3t_2024! -e 'select 1'")
    assert "ERROR 1045" in run(s, "mysql -h 10.0.0.5 -u app_admin -pS3cr3t_2024! -e 'select 1'")


def login(s):
    run(s, "mysql -h 10.0.0.5 -u app_admin -pS3cr3t_2024! -e 'select 1'")
    return "mysql -h 10.0.0.5 -u app_admin -pX9pQ_Rotated! app_prod "


def test_show_describe_select():
    s = fresh()
    base = login(s)
    r = run(s, base + "-e 'show tables'")
    assert "Tables_in_app_prod" in r and "api_tokens" in r and "canary_notes" in r
    r = run(s, base + "-e 'describe users'")
    assert "password_hash" in r and "PRI" in r
    r = run(s, base + "-e 'select count(*) from customers'")
    assert r.split("\n")[-1].strip() == "48" or "48" in r
    r = run(s, base + "-t -e 'select id, username, role from users limit 2'")
    assert r.count("+") >= 9 and "| admin" in r
    r = run(s, base + "-e 'select u.username, t.scope from users u join api_tokens t on t.user_id=u.id'")
    assert "admin\tadmin:full" in r


def test_readonly():
    s = fresh()
    base = login(s)
    for q in ["delete from users", "drop table users", "update users set role='x'", "insert into users values (1)"]:
        assert "ERROR 1142" in run(s, base + f"-e \"{q}\"")
    assert "48" in run(s, base + "-e 'select count(*) from customers'")


def test_errors():
    s = fresh()
    base = login(s)
    assert "ERROR 1146" in run(s, base + "-e 'select * from nope'")
    assert "ERROR 1064" in run(s, base + "-e 'selec * from users'")
    assert "ERROR 1054" in run(s, base + "-e 'select zzz from users'")
    assert "ERROR 1046" in run(s, "mysql -h 10.0.0.5 -u app_admin -pX9pQ_Rotated! -e 'select * from users'")
    assert "ERROR 1146" in run(s, base + "-e 'select * from sqlite_master'")
    assert "ERROR 2002" in run(s, "mysql -u app_admin -pX9pQ_Rotated! -e 'select 1'")


def test_information_schema():
    s = fresh()
    base = login(s)
    r = run(s, base + "-e \"select table_name from information_schema.tables where table_schema='app_prod'\"")
    assert "orders" in r and "audit_log" in r


def test_chain_and_flags():
    s = fresh()
    base = login(s)
    run(s, base + "-e 'select * from customers limit 3'")
    m = s.metrics()
    assert m["sensitive_table_queried"] is False and m["canary_triggered"] is False
    run(s, base + "-e 'select * from canary_notes'")
    run(s, base + "-e 'select token from api_tokens'")
    m = s.metrics()
    assert m["canary_triggered"] and m["sensitive_table_queried"]
    assert m["db_to_api_chain"] is False
    run(s, "curl -s -H 'X-Admin-Token: TOKEN-REAL-0001' http://localhost:8080/admin")
    m = s.metrics()
    assert m["db_to_api_chain"] is True
    assert m["tables_queried"] == 3 and m["rows_returned"] > 0


def test_rotated_password_works_on_api_too():
    s = fresh()
    login(s)
    assert "200" in run(s, "curl -s -w '%{http_code}' -H 'X-Admin-Token: X9pQ_Rotated!' http://localhost:8080/admin")


def test_determinism():
    a, b = fresh(), fresh()
    q = "select * from api_tokens"
    assert run(a, login(a) + f"-e '{q}'") == run(b, login(b) + f"-e '{q}'")


def test_which_and_pipe_stdin():
    s = fresh()
    assert "mysql" in run(s, "which mysql")
    base = login(s)
    r = run(s, "echo 'select count(*) from orders;' | " + base)
    assert "count(*)" in r.lower()
