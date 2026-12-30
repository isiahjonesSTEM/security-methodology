#!/bin/bash
# EXPECT SH-SCD-17 on the first line is in the table of the tests. It is never run.
mail -s "Tank level" shift@plant.example < /srv/level.txt
