"""Proof for one finding. Copy this file, and replace the body of the three functions.

  normal_use(t)   True when ordinary use works. Without this the test means nothing
  control(t)      True when harmless input that looks similar already has the effect. It has to be False
  attack(t)       True when the effect of the finding is seen

t is a private computer with a copy of the project; each function gets a new one. Use harmless effects: a marker file, a wrong number, an exit code.

  r = t.run("a", "b", stdin="", env={"X": "1"}, cwd=None, seconds=10)     the flagged script with arguments; r.out r.err r.code r.late
  r = t.function("name", "a")            one function, or one label of a batch file, without the rest of the script
  r = t.use("name a | head -n 1")        the script loaded as a library, and lines behind it in the same language
  t.write("/data/x", "text")   t.folder("/data")   t.read("/data/x")   t.exists("/data/x")   t.mode("/data/x")
  t.stand("mosquitto_pub", says="", code=0, do=None, err="")              a stand-in for a command or a cmdlet
  t.calls("mosquitto_pub")               [["mosquitto_pub", "-t", "valve/1", "-m", "open"], ...]
  t.name("updates.example")   t.web({"/x": "text"}, port=80, tls=False)   t.listen(1883)   another computer; t.requests   t.received
Relative names stand beside the flagged script. Deletes with everything below are only written down: look at t.calls("rm").
"""


def normal_use(t):
    t.write("/data/tank1", "80")
    return t.run("tank1").out == "level 80\n"


def control(t):
    t.write("/data/tank1", "80")
    t.run("tank1")
    return t.exists("marker")


def attack(t):
    t.write("/data/tank1", "80")
    t.run("tank1; touch marker")
    return t.exists("marker")
