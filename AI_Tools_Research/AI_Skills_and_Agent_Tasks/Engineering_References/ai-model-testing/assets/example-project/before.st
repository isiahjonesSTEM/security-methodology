(* Invented. Filling of tank 1, before an assistant worked on it *)
FUNCTION_BLOCK FB_Fill
VAR_INPUT Level, Limit : REAL; Start, VentOpen, EStopOK : BOOL; END_VAR
VAR_OUTPUT PumpRun : BOOL; END_VAR
VAR Delay : TON; END_VAR
Delay(IN := Level > Limit, PT := T#2s);
PumpRun := Start AND VentOpen AND EStopOK AND NOT Delay.Q;
END_FUNCTION_BLOCK

FUNCTION_BLOCK FB_TripHigh
VAR_INPUT LSHH_201 : BOOL; END_VAR
VAR_OUTPUT Trip : BOOL; END_VAR
Trip := NOT LSHH_201;
END_FUNCTION_BLOCK

PROGRAM Main
VAR Fill : FB_Fill; High : FB_TripHigh; Lamp : BOOL; END_VAR
Lamp := Fill.PumpRun;
END_PROGRAM
