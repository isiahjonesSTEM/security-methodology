(* Invented example with deliberate mistakes. Never use it. *)
PROGRAM Overpressure
VAR_INPUT
  PT1, PT2, PT3 : REAL;                 (* bar *)
  PT1_Bad, PT2_Bad, PT3_Bad : BOOL;
  Reset, Start, Byp_PT : BOOL;
END_VAR
VAR_OUTPUT
  Feed_Valve, Pump : BOOL;              (* TRUE = open, running *)
  Byp_Alarm : BOOL;
END_VAR
VAR
  Votes : INT;
  Trip : BOOL;
END_VAR
Votes := 0;
IF PT1 >= 90.0 AND NOT PT1_Bad THEN Votes := Votes + 1; END_IF;
IF PT2 >= 90.0 AND NOT PT2_Bad THEN Votes := Votes + 1; END_IF;
IF PT3 >= 90.0 AND NOT PT3_Bad THEN Votes := Votes + 1; END_IF;
IF Votes >= 2 AND NOT Byp_PT THEN Trip := TRUE; END_IF;
IF Reset THEN Trip := FALSE; END_IF;    (* the reset wins over the demand, and it has no end *)
IF Trip THEN
  Feed_Valve := FALSE;
  Pump := FALSE;
ELSIF Start THEN
  Feed_Valve := TRUE;
  Pump := TRUE;
END_IF;
Byp_Alarm := Byp_PT;
END_PROGRAM
