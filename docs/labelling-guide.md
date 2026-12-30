# Labelling guide (draft)

Judge only what the alert shows. Do not assume facts that are not there.

## Verdict: what is happening?
- **malicious**: the logs show an attack or attempted attack, even if it failed.
- **suspicious**: it could be an attack or normal activity, and the logs cannot settle it.
- **benign**: the logs support a normal explanation, and nothing important contradicts it.

## Priority: how soon must someone act?
- **high**: act now. Signs of successful access, or serious harm is likely.
- **medium**: investigate today. Unresolved, or could become serious.
- **low**: no urgent action. Blocked, harmless, or routine.

Verdict and priority are separate questions: decide each one on its own.

## Reason
One or two sentences: name the log line that decided it, and what would change your mind.

## Rules
1. Label before seeing any AI verdict for that alert.
2. If you change a label later, record the old label, the new one and why in the commit message.
