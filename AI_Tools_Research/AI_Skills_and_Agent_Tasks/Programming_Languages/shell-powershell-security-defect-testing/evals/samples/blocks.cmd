@echo off
rem what goes wrong inside of brackets
set COUNT=5
if exist "report.txt" (
  rem EXPECT-NEXT SH-BAT-33
  echo report found (all lines)
)
if exist "other.txt" (
  echo other report found ^(all lines^)
) else (
  :: one label with a command behind it
  echo nothing "(yet)"
  rem EXPECT-NEXT SH-BAT-32
  :: a label in front of the bracket
)
rem EXPECT-NEXT SH-BAT-31
if !COUNT!==5 echo five
