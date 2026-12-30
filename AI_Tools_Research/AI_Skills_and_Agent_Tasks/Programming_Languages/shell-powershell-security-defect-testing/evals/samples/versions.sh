#!/usr/local/bin/bash
# Sample with planted defects; the first line is one of them (see the tests). It needs Bash 3.2, and it is never run.
declare -A levels                                             # EXPECT SH-POR-06
levels[a]=1
echo "${levels[a]}"
wget -q https://ftp.example/bash-4.2.tar.gz                   # EXPECT SH-OLD-01
