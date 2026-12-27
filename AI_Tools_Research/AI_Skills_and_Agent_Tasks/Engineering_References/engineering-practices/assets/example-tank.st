(* A tank with an inlet valve, a mixer and a high level trip. It has mistakes on purpose. Never load it anywhere. *)
PROGRAM Tank
VAR_INPUT
  Auto, SeqOpen, HandOpen, HandClose, Start, Reset : BOOL;
  XV101_IsOpen, XV101_IsClosed, XV105_Open, M101_Runs, LT101_Good, LSHH101, LSHH101_Bypass : BOOL;
  LT101 : INT;      (* percent *)
END_VAR
VAR RETAIN Fill : BOOL; END_VAR
VAR_OUTPUT XV101_Open, XV101_Close, XV101_Fault, M101_Fwd, M101_Rev, M101_Fault, LT101_Fault, BypassLamp : BOOL; END_VAR
VAR tMove : TON; Rate : INT; END_VAR
IF Start AND LT101 < 80 THEN Fill := TRUE; END_IF;
IF LT101 > 90 THEN Fill := FALSE; END_IF;
IF Auto THEN XV101_Open := Fill; XV101_Close := NOT Fill; END_IF;
IF HandOpen THEN XV101_Open := TRUE; END_IF;
IF HandClose THEN XV101_Close := TRUE; END_IF;
tMove(IN := XV101_Open AND NOT XV101_IsOpen, PT := T#30s);
XV101_Fault := tMove.Q;
M101_Fwd := Fill;
M101_Rev := Reset AND NOT M101_Fwd;
Rate := 1000 / LT101;
END_PROGRAM
