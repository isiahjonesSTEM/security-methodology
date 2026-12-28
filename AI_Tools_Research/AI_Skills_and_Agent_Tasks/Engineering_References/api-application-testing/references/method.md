# Method

## From the call to the consequence

An application test often begins with the application. Here it begins with the plant: a call is as dangerous as the worst thing it can move. So the first step is the way from outside to control, and the first question is who checks what on it.

Six things can be checked on a way: who sent it, whether this caller may do it, whether the value is possible, how much and how fast it may change, whether it is fresh, and whether a person released it. A check in front helps. The last one counts most, because everything before it can be replaced, bypassed or changed without the plant.

## The full list, without 1,100 separate tests

Every check of every list is in the library, so nothing is dropped. Many ask the same thing in other words. So each one belongs to one of 34 themes. A theme says what must never happen, what that does to a plant, where to look, how to try it, and which design rules prevent it. A good test of a theme answers many checks. The person who tests still names each check that was really tried.

What applies comes from what the part is: its types, its systems and what it is made of. The level (1, 2 or 3) decides which checks of the verification standards are added. Without a level, a part that can hurt somebody or the environment gets 3, and every other gets 2.

## A product with several functions

A controller with a web server, a firewall with containers, or a gateway with an app is an embedded device, a software application, a host and a network device in one. It gets the checks of all of them. Then six more ask about the way between its functions:

- Does a hole in one function give rights in another?
- Does one login give every function?
- Does it join two zones that should be apart?
- Can load on one function stop another?
- Can one function be updated or restarted without the others noticing?
- Is each function on a list, and can it be switched off?

## What each result is worth

| Result | Worth |
|---|---|
| Question from a file | Somebody should look there |
| Nothing found in a file | Nothing. The pattern was not in this file |
| `fine` | Somebody who did not build it read the place |
| `problem` | It is so, and goes on the list of what happens |
| `shown` | Somebody who did not build it tried, on a copy, and could not |
| `with another skill` | Not tested yet. Named with who has to do it |
| `supporting evidence` | The part that can be tested was tested. A person has to show the rest |
| `confirmed` | A person showed it, until its end date |

If the part changes, its results start again. If it was made to happen once, a later good result needs to say what was changed.

## Where it may be tried

| Where | What |
|---|---|
| Files | Anybody, also an AI |
| Copy, bench, factory | People, and an AI under supervision. What sends, loads or changes needs a named person who approved it |
| Running plant | Only reading, by a person, with a written approval |
| Safety system in use | Nothing |

DCS, SCADA and building automation parts often stop when somebody sends them something unexpected. This is why nothing here sends anything, and why every test has a place.
