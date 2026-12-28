(* Invented example. The mistakes of example-overpressure.st are corrected. It is for teaching, not for a plant. *)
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
  Trip : BOOL := TRUE;                  (* after a power loss it stands in the safe state *)
  Byp_Time : TON;
  Reset_Edge, Start_Edge : R_TRIG;
  Demand : BOOL;
END_VAR
Votes := 0;
IF PT1 >= 90.0 OR PT1_Bad THEN Votes := Votes + 1; END_IF;   (* a faulty channel counts as a demand *)
IF PT2 >= 90.0 OR PT2_Bad THEN Votes := Votes + 1; END_IF;
IF PT3 >= 90.0 OR PT3_Bad THEN Votes := Votes + 1; END_IF;
Byp_Time(IN := Byp_PT, PT := T#30s);
Demand := Votes >= 2 AND (NOT Byp_PT OR Byp_Time.Q);
Reset_Edge(CLK := Reset);
Start_Edge(CLK := Start);
IF Reset_Edge.Q AND NOT Demand THEN Trip := FALSE; END_IF;
IF Demand THEN Trip := TRUE; END_IF;                         (* the demand comes last and wins *)
IF Trip THEN
  Feed_Valve := FALSE;
  Pump := FALSE;
ELSIF Start_Edge.Q AND NOT Reset THEN
  Feed_Valve := TRUE;
  Pump := TRUE;
END_IF;
Byp_Alarm := Byp_PT;
END_PROGRAM
