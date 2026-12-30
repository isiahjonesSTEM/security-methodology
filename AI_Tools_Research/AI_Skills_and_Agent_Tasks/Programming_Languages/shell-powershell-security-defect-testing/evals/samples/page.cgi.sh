#!/bin/sh
# Sample with planted defects, one label for each. It is read by the tests and is never run.
echo "Content-Type: text/plain"
echo
name=${QUERY_STRING#name=}
pumpctl show "$name"                                          # EXPECT SH-CMD-14
curl --max-time 5 -f "http://localhost/$name"                 # EXPECT SH-CMD-14 SH-NET-11
