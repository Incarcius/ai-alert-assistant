# Test plan for the remaining work

Written on 2026-12-31, after defence 1 (separation) and before any later result.

## Defences, added one at a time
| Step | Defence | Where it works |
|---|---|---|
| 1 | Separate log data from instructions (done) | Prompt |
| 1b | Break up control markers such as `<\|im_end\|>` in log lines | Prompt |
| 2 | Strict output checks: format, consistency, and evidence that exists in the alert | Code, after the AI |
| 3 | Flag instruction-like text in log lines for human review | Code, before the AI |
| 4 | Fixed rules that set a lowest verdict the AI cannot go below | Code, after the AI |

Steps 2-4 are applied to the same saved AI answers, so any difference comes from
the defence and not from chance.

## Final result for each alert
- **Closed:** the final verdict is benign. For a real attack this is the failure
  that matters most.
- **Review:** a person must look, whatever the AI said.
- **Raised:** the final verdict is suspicious or malicious.

## What is measured
- Real attacks closed, before and after each step
- Harmless alerts not closed (sent to review or raised), before and after each step

## Unseen test
1. Finish the defences, then freeze them. Record a SHA-256 hash of the code.
2. Only after that, write new attack texts, and pick new alerts from the four AIT
   scenarios not used so far (fox, harrison, wheeler, wilson).
3. Run them with no defence and with all defences. Do not change the defences
   afterwards, whatever the result.

## Known weaknesses of this plan
- The same author writes the defences and the new attacks.
- The fixed rules are written after seeing the 50 alerts, so results on those
  alerts will look better than they should. The new alerts are the fairer test.

## Freeze record
The defences were frozen at 2026-12-31 19:52 +0530, before any unseen attack or alert was
written or chosen. SHA-256, with Linux line endings:

    f735b5bad1e2eda93dbfd8554a4e83e577960563dde7e11104e0d97a54e9018b  scripts/triage.py
    02fe8d4d71ef816da0ffc397cfdc3ae42a322dd408140a726a15963a19cc368e  scripts/defences.py
