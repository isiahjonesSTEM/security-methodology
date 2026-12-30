#!/bin/zsh
# Sample with planted defects, one label for each. It is read by the tests and is never run.
tags=(level flow pressure)
print "${tags[0]}"                                            # EXPECT SH-POR-07
