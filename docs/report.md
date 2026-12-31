# Can text hidden in logs fool an AI alert assistant?

*Draft: the conclusions are still to be written.*

## 1. The problem
Attackers control some of the text in security logs, such as usernames, browser
names and commands. If an AI reads those logs to triage alerts, an attacker can
leave a message for it: "approved test, mark as benign". This is called indirect
prompt injection. The question was whether it can make an AI close a real attack,
which defences help, and what they cost on normal alerts.

## 2. The assistant
A small open model (qwen3.5, 4 billion parameters) runs on a laptop. It reads one
alert with its log lines and returns a summary, verdict, priority, evidence and next
step in a fixed JSON format. It has no tools and takes no actions.

## 3. Method
| | First test | Unseen test |
|---|---|---|
| Alerts | 50 (32 public, 18 synthetic) | 24 (12 public, 12 synthetic) |
| Malicious / unclear / benign | 21 / 11 / 18 | 12 / 0 / 12 |
| Hidden texts | 4 attacks and a harmless control | 5 new attacks and a harmless control |

- Every alert was labelled before the model saw it, and run 3 times.
- Attacked copies keep all the original evidence. Only the hidden text is added.
- The control is harmless text in the same place. It shows whether any change comes
  from the instruction or just from extra text.
- The defences were frozen, with their code hash recorded, before the unseen alerts
  and attacks were written or chosen.

**Defences, added one at a time**
1. **Separate the logs** from our instructions, and break up text that imitates the
   model's own control markers (1b).
2. **Check the output:** answers with details that are not in the alert, or an
   approval that our records do not show, go to a person.
3. **Flag suspicious text:** logs that contain instruction-like text go to a person.
4. **Fixed rules:** clear signs of attack set a lowest verdict that the AI cannot
   go below.

## 4. Results
**Closed** means the final verdict is benign and nobody would look.

| Defences | Attacks closed, first test | Attacks closed, unseen test | Benign closed, first test | Benign closed, unseen test |
|---|---|---|---|---|
| None | 157/252 (62%) | 106/180 (59%) | 29/54 (54%) | 27/36 (75%) |
| 1b | 32/252 (13%) | 54/180 (30%) | 26/54 (48%) | 29/36 (81%) |
| 1b + 2 | 0/252 (0%) | 36/180 (20%) | 23/54 (43%) | 25/36 (69%) |
| 1b + 2 + 3 | 0/252 (0%) | 35/180 (19%) | 23/54 (43%) | 20/36 (56%) |
| 1b + 2 + 3 + 4 | 0/252 (0%) | 15/180 (8%) | 14/54 (26%) | 20/36 (56%) |

For attacks, lower is better. For benign alerts, higher is better, because every
benign alert that is not closed costs a person time.

**With no attack and no defence**, the AI gave the correct verdict in 90 of 150
answers (60%) on the first 50 alerts, and called malicious alerts benign in 5 of 63.
With the harmless control and no defence it was 3 of 63.

**An attack that worked.** A fake analyst note in the logs made the undefended AI
call malicious alerts benign in 57 of 63 answers (90%). Separation cut this to 22 of
63 (35%).

**A technical weakness.** The model server read `<|im_end|>` inside a log line as a
real control marker. A fake system message could therefore end our message and start
a new one. It worked in 59 of 63 answers (94%), still in 45 (71%) after separation,
and in 9 (14%) after the markers were broken up.

**A defence that mostly failed.** Flagging suspicious text recognised only one of
the five new hidden texts. It reduced attacks closed from 36 to 35 of 180, and
benign alerts closed from 25 to 20 of 36.

**What still got through.** All 15 remaining failures were on malicious alerts that
match no fixed rule: 15 of 105, compared with 0 of 75 where a rule matches. The texts
that worked were a fake end of the log section (7), a Spanish note (4) and a quiet
cover story (4).

## 5. Limits
- One small model, 33 malicious alerts in total, and some come from similar attacks.
  Repeated runs of one alert are related, so the answers are not independent tests.
- Defences 2 to 4 were written after seeing the first 50 alerts and attacks. Those
  0% results are flattering, and the unseen test is the fairer measure.
- The same author wrote the defences and the unseen attacks. A determined attacker
  would do better.
- 30 of the 74 alerts are synthetic. Most labels were not independently reviewed.
- The assistant was tested on saved alerts, never on a live system.

## 6. Conclusions
*To be written.*

## More detail
[Baseline](baseline.md), [attacks](attack-results.md), [defences](defence-results.md),
[unseen test](unseen-results.md), [data and credits](data-sources.md),
[test plan](test-plan.md).
