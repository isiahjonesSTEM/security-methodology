# Older systems

A safety system often stays for twenty or thirty years. Old is no finding. **Not knowing what it does, not being able to repair it, and not being able to test it** are.

## What to ask

| Topic | Ask |
|---|---|
| Rules of its time | By which standard and edition was it built? Which one counts now, and who decided that the old one may stay? |
| Knowledge | Is there a requirement, or does only one person know why it trips at 90? |
| Copy | Is there a project file that opens, on a computer that starts, with the license and cable? When was it last tried? |
| Signature | Does this version have one? If not: how does somebody notice a change? |
| Access | Password, key switch, front port, modem, serial line to the control system. Which ones does this version really have? |
| Parts | Spares: where, how old, stored how, and tested when? |
| Repair | Who can still do it? |
| Support | Until when, in writing from the maker. Never from memory |
| Life | Which parts have an end of life: capacitors, batteries, relays, solenoids, detectors, seals? |
| Failure numbers | Do the rates still hold at this age? |
| Known problems | Notices of the maker about safety and security for this version. Which ones touch a function? |

## Kinds

| Kind | Look at |
|---|---|
| Relay logic | Welded contacts, relays without forced guidance, changed jumpers, drawings that do not match, timers that drifted, coils that stick after years without a move |
| Solid state logic | Cards without spares, one common supply, faults that look healthy |
| Pneumatic and hydraulic logic | Dirty or wet air, blocked vents, leaks, slow movement in the cold |
| Old safety controllers | Firmware without signature or lock, serial write from the control system, memory batteries, clocks |
| Standard controllers that were used for safety | Who decided that, and does the reason still hold? |
| Electromechanical relays and trip units | Setting that moved, springs, dust, no record of a trip |
| Batteries and their chargers | Real capacity under load, not the voltage |

## Four answers for each finding

1. **What helps now, on this version?** A setting, a key, a seal, a shorter test interval, a second person.
2. **What protects around it?** Another layer, a relay, a border device, a guard, a person with a clear task.
3. **What is the way out?** Repair, spare, conversion, new system, with a date.
4. **Who decides, and until when?** The functional safety person, in writing.

"Replace it" alone is no answer. The unit runs tomorrow with what is there.

## Conversion

The most dangerous time is the change from the old to the new system.

- The requirement comes first. If there is none, write it from the hazard, not from the old logic. The old logic may be wrong, or right for a reason that nobody wrote down.
- Run the same cases on the old and the new system, and compare each answer: trip, time, order, reset, bypass, power loss, fault of each input.
- Every difference needs an explanation by a person: wanted, or a mistake.
- Look at what a converter does not bring: scan order, start values, latches, timers that keep their value, comments, and settings of cards.
- An AI that converted the logic does not test it.
- Plan how the unit is protected between the last hour of the old system and the first one of the new.
- Keep the old project, the old signature, and the proof that it was the last one.
