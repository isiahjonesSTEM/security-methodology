"""What the scanner knows about plants: libraries for protocols, SCADA and gateways, calls that change something on a device, and names of equipment and units."""
import re

SCADA = re.compile(r"\bcom\.inductiveautomation\.|\bjavax\.baja\.|\bcom\.tridium\.|\bcom\.serotonin\.(mango|m2m2)|\borg\.scada_lts|\borg\.eclipse\.scada|\borg\.openmuc\.framework|\borg\.phoebus|\borg\.csstudio|\bcom\.wonderware|\bcom\.siemens\.")
IGNITION = re.compile(r"\bcom\.inductiveautomation\.")
NIAGARA = re.compile(r"\bjavax\.baja\.|\bcom\.tridium\.")
PROTOCOL = re.compile(r"(?i)\b(net\.wimpi\.modbus|com\.ghgande\.j2mod|com\.digitalpetri\.modbus|com\.serotonin\.modbus4j|com\.serotonin\.bacnet4j|com\.infiniteautomation|org\.eclipse\.milo|org\.opcfoundation|com\.prosysopc|Moka7|com\.github\.s7connector|com\.sourceforge\.snap7|org\.apache\.plc4x|etherip|org\.openmuc|com\.beanit|com\.automatak\.dnp3|io\.stepfunc|tuwien\.auto\.calimero|com\.pi4j|org\.eclipse\.paho|com\.hivemq|org\.apache\.kafka|org\.apache\.activemq|com\.rabbitmq|com\.fazecast\.jSerialComm|gnu\.io|jssc|de\.re\.easymodbus|org\.jlibmodbus|com\.intelligt\.modbus)")
MODBUS = re.compile(r"(?i)modbus")

# calls that change something on a device or in a plant
WRITE = re.compile(r"^(write(Single|Multiple)?(Holding)?(Register|Coil|Tag|Point|Value|Property|PresentValue|Area|Variable|Output|DO|AO|Data|Bool|Bit|Block)s?(Async|Sync|Blocking)?|write(Async|Synchronously|Blocking)|maskWriteRegister|DBWrite|MBWrite|ABWrite|PlcStop|PlcColdStart|PlcHotStart|WriteArea|WriteMultiVars|setDataValues|operate|directOperate|selectAndOperate|(single|double|setNormalizedValue|setScaledValue|setShortFloat|regulatingStep|bitString)Command|setPresentValue|sendCommand|issueCommand|executeCommand|setTagValue|setPointValue|setOutput|setSetpoint|setSetPoint|updateTag)$")
WRITE_LOOSE = {"write": re.compile(r"(?i)opc|tag|plc|s7|modbus|master|knx|ethernetip|cip|bacnet|point|device(?!stream)"), "setValue": re.compile(r"(?i)master|modbus|bacnet|point|tag|slot|writable|output"), "set": re.compile(r"(?i)writable|point|slot|component|coil|register"), "invoke": re.compile(r"(?i)component|writable|point"), "high": None, "low": None, "setState": re.compile(r"(?i)pin|gpio|relay|output|valve|pump|motor|digital"), "toggle": re.compile(r"(?i)pin|gpio|relay|output|valve|pump"), "pulse": re.compile(r"(?i)pin|gpio|relay|output"), "on": None, "off": None, "pwm": re.compile(r"(?i)pin|pwm|servo"), "setPwm": re.compile(r"(?i)pin|pwm|servo|fan|motor")}
WRITE_TYPES = {"WriteRegisterRequest", "WriteMultipleRegistersRequest", "WriteSingleRegisterRequest", "WriteRegistersRequest", "WriteCoilRequest", "WriteMultipleCoilsRequest", "WriteCoilsRequest", "WritePropertyRequest", "WriteSingleCoilRequest", "WriteRequest", "WriteValue"}
EQUIPMENT = re.compile(r"(?i)valve|pump|motor|heater|burner|(?<![a-z])fan(?![a-z])|compressor|breaker|relay|damper|dos(ing|er)|chlor|actuator|contactor|conveyor|turbine|boiler|chiller|(?<![a-z])vfd|(?<![a-z])drive(?!r)|gate(?!way)|crane|elevator|robot|servo|solenoid|coil|setpoint|set_point|(?<![a-z])plc|reactor|agitator|mixer|feeder|furnace|kiln|igniter|sprinkler|siren|beacon|generator|inverter(?!s)|charger|(?<![a-z])output(?!stream|s?\b(file|path|text|dir))")
SENSOR = re.compile(r"(?i)temp(erature)?(?!late|orary|file|dir)|pressure|(?<![a-z])level(?!s\b)|flow(?!er)|speed|(?<![a-z])rpm|sensor|vibration|humidity|voltage|current(?=$|[A-Z_]*(amps|reading|value))|torque|position|weight|(?<![a-z])ph\b|concentration|oxygen|(?<![a-z])gas|smoke|flame|measure|reading|analog|(?<![a-z])ain?\d|density|conductivity|turbidity|frequency")
SAFETY = re.compile(r"(?i)interlock|(?<![a-z])trip(?!le|s?\b)|(?<![a-z])e_?stop|emergency|safety|(?<![a-z])esd|(?<![a-z])sis\b|permissive|shutdown_?(valve|system)|guard(?=[_A-Z]|door|$)|light_?curtain|relief|over(pressure|temp|speed|current|fill)|high_?high|low_?low|alarm|protection|limit_?switch|watchdog")
BYPASS = re.compile(r"(?i)bypass|override|defeat|inhibit|(skip|ignore|disable|suppress|mask|without|no)_?(all_?)?(check|interlock|safety|alarm|trip|limit|permissive|protection|validation|estop)|force_?(on|off|output|open|close|start|run|value|mode)?(?=$|[A-Z_ ])|test_?mode|simulat(e|ion|or)|maintenance_?mode|jumper|jog_?mode|commissioning_?mode")
MESSAGE = re.compile(r"^(messageArrived|onMessage|handleMessage|onMessageReceived|messageReceived|channelRead0?|handleDelivery|consume|onData|receive|processCommand|handleCommand|onCommand)$")
SLOT = {"BComponent", "BNumericWritable", "BBooleanWritable", "BControlPoint", "BEnumWritable", "BStringWritable", "BObject"}

UNITS = {}
for _kind, _names in {"pressure": "bar mbar psi psig kpa mpa pa atm inh2o mmhg", "temperature": "celsius fahrenheit kelvin degc degf deg_c deg_f", "time": "ms millis milliseconds msec sec secs seconds minutes mins min_ hours hrs micros nanos ns us", "length": "mm cm inch inches meters metres feet ft micron", "flow": "gpm lpm m3h m3_h cfm lps gph", "speed": "rpm rps hz percent pct", "mass": "kg lbs lb grams tons", "power": "kw mw hp watts", "volume": "gallons liters litres m3"}.items():
    for _n in _names.split():
        UNITS[_n.rstrip("_")] = (_kind, _n.rstrip("_"))
ALIKE = [{"ms", "millis", "milliseconds", "msec"}, {"sec", "secs", "seconds"}, {"minutes", "mins", "min"}, {"hours", "hrs"}, {"micros", "us"}, {"nanos", "ns"}, {"celsius", "degc", "deg_c"}, {"fahrenheit", "degf", "deg_f"}, {"inch", "inches"}, {"feet", "ft"}, {"meters", "metres"}, {"percent", "pct"}, {"lb", "lbs"}, {"liters", "litres"}, {"psi", "psig"}, {"m3h", "m3_h"}]


def words_of(name):
    """temperatureDegF, max_pressure_psi -> lower case words"""
    last = (name or "").split(".")[-1]
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", last)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return [w for w in s.lower().split("_") if w]


def unit_of(name):
    """(kind, unit) when the last words of a name say in which unit it is."""
    w = words_of(name)
    if len(w) < 2:
        return None
    for n in ("_".join(w[-2:]), w[-1]):
        if n in UNITS and n not in ("pa", "us", "in"):
            k, x = UNITS[n]
            if n in ("min", "max"):
                return None
            return k, next((sorted(a)[0] for a in ALIKE if x in a), x), x
    return None


def is_write(name, short, target, imports, new=False):
    """Does this call change something on a device?"""
    if new:
        return short in WRITE_TYPES and bool(PROTOCOL.search(imports) or SCADA.search(imports))
    if WRITE.match(name):
        return bool(PROTOCOL.search(imports) or SCADA.search(imports) or EQUIPMENT.search(target + " " + name) or re.search(r"(?i)modbus|bacnet|opc|plc|tag", target + short))
    if name in WRITE_LOOSE:
        want = WRITE_LOOSE[name]
        if want is None:
            return bool(re.search(r"(?i)gpio|pin|relay|output|valve|pump|motor|heater|fan|burner|digital", target + " " + short)) and short not in ("Logger", "Assert")
        return bool(want.search(target + " " + short)) and not re.search(r"(?i)stream|writer|reference|atomic|threadlocal|cell|property|spinner|slider|progress|field$", short + target)
    return False


ON = re.compile(r"(?i)^(high|on|open|start|enable|energi[sz]e|activate|run|switchOn|turnOn|engage)$")
OFF = re.compile(r"(?i)^(low|off|close|stop|disable|deenergi[sz]e|de_?activate|switchOff|turnOff|disengage|halt)$")
