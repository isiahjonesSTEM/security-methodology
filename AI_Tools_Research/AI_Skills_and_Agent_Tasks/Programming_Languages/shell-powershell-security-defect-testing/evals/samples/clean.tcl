#!/usr/bin/env tclsh
# Adds up the levels of the tanks. Owner: controls team, version 2.
# Correct code that looks like the planted defects. Nothing here is reported.
package require Tcl 8.6
set limit 5
proc over {level limit} {
    return [expr {$level > $limit}]
}
set names {a b c}
set total 0
set in [open /srv/levels.txt r]
while {[gets $in line] >= 0} {
    if {![string is double -strict $line]} {
        continue
    }
    set total [expr {$total + $line}]
}
close $in
if {[catch {exec /usr/bin/uptime} text]} {
    puts stderr "uptime failed: $text"
    exit 1
}
foreach name $names {
    switch -exact -- $name {
        a { puts first }
        default { puts [list $name [over $total $limit]] }
    }
}
if {[lindex $names 0] eq "a"} {
    puts "a comes first"
}
