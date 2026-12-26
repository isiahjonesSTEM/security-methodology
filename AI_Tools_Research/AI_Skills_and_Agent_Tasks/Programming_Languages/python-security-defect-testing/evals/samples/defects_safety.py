"""Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it."""
import os
import subprocess
import time
import winreg  # EXPECT PY-PLT-01


def drive(plc, value):
    try:
        plc.write_register(4, value)
    except Exception:
        log("write failed")  # EXPECT PY-SAF-01


def regulate(io):
    level = io.read_level_sensor(3)
    io.set_valve(level * 2)  # EXPECT PY-SAF-02


def too_hot(text):
    degrees = float(text)
    if degrees > 80.0:  # EXPECT PY-SAF-03
        return True
    return False


def store(tank, value, now):
    tank.value = value
    tank.last_update = now  # EXPECT PY-SAF-04


def arm(timeout_s):
    timeout_ms = timeout_s  # EXPECT PY-SAF-05
    start_timer(timeout_ms)


def move_a(tank_lock, log_lock):
    with tank_lock:
        with log_lock:  # EXPECT PY-SAF-06
            work()


def move_b(tank_lock, log_lock):
    with log_lock:
        with tank_lock:  # EXPECT PY-SAF-06
            work()


def control(io):
    while True:
        io.run_pid(io.read_flow_sensor())
        time.sleep(0.1)  # EXPECT PY-SAF-07


def service(plant):
    plant.interlock_bypass = True  # EXPECT PY-SAF-08


def wait_ready(device):
    start = time.time()
    while not device.ready():
        if time.time() - start > 5:  # EXPECT PY-SAF-09
            raise TimeoutError


def serve(sock, device):
    sock.settimeout(5)
    message = sock.recv(64)
    if message[:1] == b"r":
        device.factory_reset()  # EXPECT PY-ACC-01


def login(form, user):
    return check_password_hash(user.password_hash, form["password"])  # EXPECT PY-ACC-02


def many(a, b, c):  # EXPECT PY-QLT-01
    if a == 1: return 1
    if a == 2: return 2
    if a == 3: return 3
    if a == 4: return 4
    if a == 5: return 5
    if b == 1: return 1
    if b == 2: return 2
    if b == 3: return 3
    if b == 4: return 4
    if b == 5: return 5
    if c == 1: return 1
    if c == 2: return 2
    if c == 3: return 3
    if c == 4: return 4
    if c == 5: return 5
    if a == b: return 6
    if b == c: return 7
    if a == c: return 8
    if a > b: return 9
    if b > c: return 10
    return 0


def deep(rows):
    for a in rows:
        for b in a:
            if b:
                for c in b:
                    if c:
                        while c.more():  # EXPECT PY-QLT-02
                            c.take()


def never(a):
    return a
    a += 1  # EXPECT PY-QLT-03


def send(queue):
    sent = queue.push(1)  # EXPECT PY-QLT-04


# TODO handle a full queue  EXPECT PY-QLT-06


def report(name):
    with open(name) as fh:  # EXPECT PY-PLT-02
        text = fh.read()
    os.chmod(name, 0o600)  # EXPECT PY-PLT-03
    return text


def tool():
    subprocess.run("C:\\Program Files\\Plant Tool\\tool.exe /start", check=True, timeout=5)  # EXPECT PY-PLT-04


def settings():
    return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "Software\\Plant", 0, winreg.KEY_ALL_ACCESS)  # EXPECT PY-PLT-05


def show(document):
    os.startfile(document)  # EXPECT PY-PLT-06


def backup(password):
    subprocess.run(["dbdump", "--password", password], check=True, timeout=60)  # EXPECT PY-PLT-07
