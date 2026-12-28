#!/bin/sh
# Samples with deliberate defects. Do not use any of this.
sqlcmd -S hist1 -U sa -P Copper-Kettle-5 -i clean.sql # EXPECT SQL-ERR-06 SQL-SEC-01 SQL-PRV-01
pg_dump plant > /srv/out/plant.dump # EXPECT SQL-BAK-02 SQL-CRY-06
