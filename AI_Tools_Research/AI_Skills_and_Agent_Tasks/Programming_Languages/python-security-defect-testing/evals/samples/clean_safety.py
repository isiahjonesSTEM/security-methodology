"""Correct code that looks like the defects in defects_safety.py."""
import math
import os
import subprocess
import time

try:
    import winreg
except ImportError:
    winreg = None


def drive(plc, value):
    try:
        plc.write_register(4, value)
    except OSError:
        plc.outputs_off()
        raise


def regulate(io):
    level = io.read_level_sensor(3)
    if not 0 <= level <= 100:
        io.close_valve()
        return
    io.set_valve(level * 2)


def too_hot(text):
    degrees = float(text)
    if not math.isfinite(degrees):
        raise ValueError("not a number")
    return degrees > 80.0


def store(tank, value, now):
    tank.value = value
    tank.last_update = now


def current(tank, now):
    if now - tank.last_update > 5:
        raise ValueError("too old")
    return tank.value


def arm(timeout_s):
    timeout_ms = timeout_s * 1000
    start_timer(timeout_ms)


def copy_one(first_lock, second_lock):
    with first_lock:
        with second_lock:
            work()


def copy_two(first_lock, second_lock):
    with first_lock:
        with second_lock:
            work()


def control(io):
    due = time.monotonic()
    while True:
        io.run_pid(io.read_flow_sensor())
        due += 0.1
        time.sleep(max(0, due - time.monotonic()))


def end_service(plant):
    plant.interlock_bypass = False


def wait_ready(device):
    start = time.monotonic()
    while not device.ready():
        if time.monotonic() - start > 5:
            raise TimeoutError


def serve(sock, device, session):
    sock.settimeout(5)
    message = sock.recv(64)
    if message[:1] == b"r" and session.is_admin:
        device.factory_reset()


def login(form, user):
    if user.failed_logins > 4:
        return False
    return check_password_hash(user.password_hash, form["password"])


def report(name):
    with open(name, encoding="utf-8") as fh:
        return fh.read()


def tool():
    subprocess.run(["C:\\Program Files\\Plant Tool\\tool.exe", "/start"], check=True, timeout=5)


def settings():
    return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "Software\\Plant", 0, winreg.KEY_READ)


def backup(password):
    subprocess.run(["dbdump", "--password-stdin"], input=password, text=True, check=True, timeout=60)


def protect(name):
    os.replace(name + ".new", name)
