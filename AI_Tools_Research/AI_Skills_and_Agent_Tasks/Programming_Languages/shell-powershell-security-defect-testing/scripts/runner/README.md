# Runner

`step.py` runs one step of a proof. `prove.py` starts it for normal use, control and attack, each time anew.

On Linux it first builds a private computer around itself, with the name spaces of the kernel: its own files in memory, processes, devices and network. Your programs can only be read there; `/etc`, `/home`, `/dev`, `/sys` and all other folders are new and nearly empty, and the network has no way out. Then it looks from inside whether that is closed. One hole, and it runs nothing.

A script on the private computer finds stand-ins for commands that end, install or change a system. `sudo` and `su` just run the command behind them. Deletes with everything below, disk tools and `dd` are written down and never carried out. Stand-ins that a proof adds go to the same place, in front of the real programs.

This protects your computer from mistakes in a script. It is not made to hold a program that wants to break out, so use a separate machine for code you do not trust. The project's own tests, which `fix_pr.py` runs, are outside of it.
