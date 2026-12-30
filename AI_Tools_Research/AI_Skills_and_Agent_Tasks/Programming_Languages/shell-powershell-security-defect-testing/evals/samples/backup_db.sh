#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
mysqldump --result-file=/srv/backup/plant.sql plant           # EXPECT SH-FIL-12 SH-FIL-17
