#!/usr/bin/env tclsh
# Sample with planted defects, one label for each. It is read by the tests and is never run.
set typed [gets stdin]
set limit 5
eval "puts $typed"                                            ;# EXPECT SH-TCL-01
puts [expr $typed + 1]                                        ;# EXPECT SH-TCL-02
puts [exec ping -c 1 $typed]                                  ;# EXPECT SH-TCL-03
catch {file copy a.csv b.csv}                                 ;# EXPECT SH-TCL-04
proc over {level} {
    return [expr {$level > $limit}]                           ;# EXPECT SH-TCL-15
}
puts [over 4]
if {$typed == "off"} {                                        ;# EXPECT SH-TCL-16
    puts off
}
set log [open run.log a]                                      ;# EXPECT SH-TCL-17
puts $log $typed
switch $typed {                                               ;# EXPECT SH-TCL-18
    on { puts on }
    default { puts other }
}
puts [expr {010 + 1}]                                         ;# EXPECT SH-TCL-20
source /tmp/more.tcl                                          ;# EXPECT SH-TCL-21
