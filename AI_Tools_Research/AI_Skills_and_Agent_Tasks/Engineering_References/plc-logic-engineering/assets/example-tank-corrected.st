(* The same tank, corrected. One thing is left on purpose: a level that is frozen is not noticed. Can you add that?
   It is an example, not advice for your plant. Never load it anywhere. *)
PROGRAM Tank
VAR_INPUT
  Auto, SeqOpen, HandOpen, HandClose, Start, Reset : BOOL;
  XV101_IsOpen, XV101_IsClosed, XV105_Open, M101_Runs, LT101_Good, LSHH101, LSHH101_Bypass : BOOL;
  LT101 : INT;      (* percent *)
END_VAR
VAR_OUTPUT XV101_Open, XV101_Close, XV101_Fault, M101_Fwd, M101_Rev, M101_Fault, LT101_Fault, BypassLamp, Fill : BOOL; END_VAR
VAR tMove, tRest1, tRest2, tRun : TON; eStart : R_TRIG; Rate : INT; Seen, Want, Trip, OldFwd, OldRev : BOOL; END_VAR
(* a new press counts, a button that was already held when power came does not *)
eStart(CLK := Start AND Seen);
IF NOT Start AND NOT HandOpen AND NOT Reset THEN Seen := TRUE; END_IF;
LT101_Fault := NOT LT101_Good OR LT101 < 0 OR LT101 > 100;
BypassLamp := LSHH101_Bypass;
(* the trip is latched, and only a reset without demand clears it *)
Trip := LSHH101 OR (Trip AND NOT Reset);
Fill := (Fill OR (eStart.Q AND LT101 < 80)) AND NOT Trip AND NOT Reset AND NOT LT101_Fault AND LT101 <= 90;
(* one place decides about the valve, and closing wins *)
Want := ((Auto AND Fill) OR (HandOpen AND Seen)) AND NOT HandClose AND NOT Trip AND NOT XV105_Open AND NOT LT101_Fault;
XV101_Open := Want;
XV101_Close := NOT Want;
tMove(IN := (XV101_Open AND NOT XV101_IsOpen) OR (NOT XV101_IsOpen AND NOT XV101_IsClosed), PT := T#10s);
XV101_Fault := tMove.Q OR (XV101_IsOpen AND XV101_IsClosed);
(* each direction waits until the other one was off for a while *)
tRest1(IN := NOT OldRev, PT := T#2s);
tRest2(IN := NOT OldFwd, PT := T#2s);
M101_Fwd := Fill AND tRest1.Q AND NOT OldRev;
M101_Rev := NOT Fill AND Reset AND Seen AND tRest2.Q AND NOT M101_Fwd AND NOT OldFwd;
OldFwd := M101_Fwd;
OldRev := M101_Rev;
tRun(IN := (M101_Fwd OR M101_Rev) <> M101_Runs, PT := T#2s);
M101_Fault := tRun.Q;
IF LT101 > 0 THEN Rate := 1000 / LT101; ELSE Rate := 0; END_IF;
END_PROGRAM
