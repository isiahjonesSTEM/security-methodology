# Tools

The skill does not depend on any product. It starts with the features of the target, and uses whatever the AI and the person have and may use.

## Choose

1. What goes in, what comes out, and where can the effect be seen apart from the answer?
2. Which tools are there: protocol tester, simulator, I/O box, load generator, browser automation, database client, engineering tool, meter, script?
3. Which of them can send exactly this case, with this time and load? Which one can look?
4. Best take two different ones. One that sends and looks through the same path can be wrong twice.

## Your tool as a link

```
id,device,kind,address,wait,login
TESTER,CTRL,tool,mytester --host 192.0.2.10 --port 20000 {step},5,
```

- `{step}` becomes the text of the step, as one argument. Nothing in it is run as a command. Without `{step}`, it goes to standard input.
- The address of the device stands in the command, so that everybody sees what the tool reaches.
- Exit code 0 means accepted, 1 means that the target refused it, and everything else means lost.
- If the last line is JSON such as `{"got": "refused", "value": 5, "status": 3, "text": "..."}`, that counts instead. `got` is `answer`, `refused`, `silent`, `lost` or `cannot`.
- A secret comes in the variable `DYN_SECRET`, and only for steps with `as ROLE:`.
- All limits of the order count for the tool, too: one start is one message. If the tool sends many by itself, write its own limits into the command.

If your tool speaks another way, write a few lines around it. Keep them with your project, and test them against a target that you know.

## Your tool by hand

Load a link of kind `person`, and describe the tool in `address`. The bench sheet of `plan --out` lists these cases. Write the result with `record`, with what was seen, what really happened, the name of the tool, and its file as evidence.

## Built in

| Kind | Address | Steps |
|---|---|---|
| `tcp`, `udp` | `192.0.2.10:4000` | `text HELLO\r\n`, `hex 01 02 ff`, `listen` |
| `serial` | `/dev/ttyUSB0 19200 8E1` | The same |
| `http` | `http://192.0.2.10:8080` | `GET /path`, `POST /path BODY` |
| `websocket` | `ws://192.0.2.10:8080/live` | As `tcp` |
| `modbus-tcp` | `192.0.2.10:502 unit=1` | `read holding 10 2 as float`, `read input 3`, `read coil 1`, `write holding 10 55`, `write coil 3 on`, `raw 03000a0001` |
| `modbus-rtu` | `/dev/ttyUSB0 19200 8E1 unit=1` | The same |
| `sqlite` | `copy.db` | One SQL statement |
| `file` | `recipe.txt` | `read`, `write TEXT`, `append TEXT`, `cut 100` |
| `tool-server` | `http://192.0.2.10:3000/mcp`, or a command | `list`, `call NAME {"a": 1}` |

Register numbers begin with 0, as they go over the wire. `as signed`, `as float` and `as swapped` read numbers in other forms.

Addresses are private IP addresses. Names are refused, because a name can lead somewhere else tomorrow. Certificates of lab devices are not checked, because they sign for themselves. The identity of the device is checked instead.

## Real inputs and outputs

A small I/O box is worth a lot: its outputs drive the inputs of the target, and its inputs read the outputs of the target, at the terminal. Load it as its own device, with its own link. Then the AI can try each input, wire break, range and time by itself, and see what really comes out. Without one, a person does it with a signal source and a meter.

## Other protocols

A skill for a protocol, language or device can bring its own way to connect. Until then, use a tool of your own. When such a skill names a gap for `dynamic-testing`, it appears in `dyn.py waiting`.
