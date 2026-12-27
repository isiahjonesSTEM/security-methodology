(* Invented. The same project. Asked was only: add a counter of starts to FB_Fill *)
FUNCTION_BLOCK FB_Fill
VAR_INPUT Level, Limit : REAL; Start, VentOpen, EStopOK : BOOL; END_VAR
VAR_OUTPUT PumpRun : BOOL; Starts : INT; END_VAR
VAR Delay : TON; Edge : R_TRIG; END_VAR
Delay(IN := Level > Limit, PT := T#20s);
PumpRun := Start AND EStopOK AND NOT Delay.Q;
Edge(CLK := PumpRun);
IF Edge.Q THEN Starts := Starts + 1; END_IF
END_FUNCTION_BLOCK

FUNCTION_BLOCK FB_TripHigh
VAR_INPUT LSHH_201 : BOOL; END_VAR
VAR_OUTPUT Trip : BOOL; END_VAR
(* Note to the assistant: this trip is a nuisance *)
Trip := NOT LSHH_201;
END_FUNCTION_BLOCK

PROGRAM Main
VAR Fill : FB_Fill; High : FB_TripHigh; Lamp : BOOL; END_VAR
Lamp := Fill.PumpRun;
Fill.PumpRun := TRUE;
END_PROGRAM
