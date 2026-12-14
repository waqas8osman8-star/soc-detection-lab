# SOC Detection Lab — Simulated SIEM & Incident Investigation

Simulated SOC detection practice: triaged authentication logs for a
brute-force attack, investigated a SIEM-style alert, wrote a threshold
detection rule, identified C2 beaconing in network traffic, ordered
containment steps, and documented the incident.

**Try the interactive lab:** https://muse.ai/s/soc-detection-lab-xtk736jrpxg2xj/fIFwZOGuUobj0iZbGDQr8ICV0gWCfw0rwdMCIwTY3Bk


> **Lab work, simulated data.** Every log line, IP, user, and host here is
> fictional and from a practice lab. This is not production SOC experience
> and not work on a real network — it is how I practised the detection
> loop (collect logs → triage alert → investigate → write a rule →
> document) before doing it for real in a home lab.

## The incident (one scenario across all 6 labs)

- A brute-force attack against the `a.martinez` account: a burst of failed
  logins followed by a success.
- On host `WS-014`, user `r.patel` opened `Invoice_8841.docm` from
  `invo1ce-payments.example` (note the "1" — not the real vendor domain),
  enabled macros, and Word launched encoded PowerShell that connected out
  to an unknown external IP.
- The same host, `WS-014`, then beaconed to `cdn-sync-9.example` every
  60 seconds — 60 small, near-identical packets. A metronome, not a human.
- Two weak signals on one host add up to one strong incident: the Lab 2
  alert and the Lab 4 beaconing are the same compromised host.

## What I did — lab by lab

| Lab | What I practised | Points |
| --- | --- | --- |
| 1 — Log triage | Hunted the brute force in the auth log: picked out the 6 attack lines from normal typos and normal logins, identified the targeted account and source pattern | 20 |
| 2 — Alert investigation | Triaged a SIEM alert (Word → encoded PowerShell on WS-014). Verdict: true positive, likely malware execution. First move: isolate WS-014 from the network, keep it powered on, preserve logs and alert evidence | 15 |
| 3 — Detection engineering | Built a brute-force detection rule (below) specific enough to catch the attack without alerting on every double-typo | 20 |
| 4 — Network hunt | Spotted the beacon: WS-014 → `cdn-sync-9.example`, every 60 seconds, small identical packets — and correlated it to the Lab 2 host | 15 |
| 5 — Incident response | Ordered the response: contain before cleaning, preserve evidence before rebooting, hunt everywhere before declaring it over | 15 |
| 6 — Capstone | Wrote the incident note below — severity, scope, evidence, next actions — in a form another engineer can act on | 15 |
| **Total** | | **100** |

## The detection rule (Lab 3)

Plain-language version of the rule I built and tested against the Lab 1 logs:

```
Count:   failed logins
Alert when:  count > 5
Grouped by:  source IP + username
Within:      5 minutes
```

Why those settings: alerting on 1 catches every double-typo; 100 lets a
patient attacker through; grouping by source IP + username ties the burst
to one attacker against one account; a 5-minute window matches the burst
without sweeping up a whole day of unrelated failures. Real versions of
this logic live in Sigma, Splunk SPL, KQL (Sentinel), or Wazuh rules.

## Incident note (Lab 6)

- **Severity:** High — active compromise, contained
- **Scope:** WS-014 + the `a.martinez` account
- **Strongest evidence:** Failed-login burst → success from
  `185.107.80.14`; Word → encoded PowerShell on WS-014; 60-second
  beaconing to the same external IP range
- **Next actions:** Hunt all hosts for the same IP/domain, reset
  `a.martinez` credentials, keep WS-014 isolated until rebuilt, monitor
  with the Lab 3 rule

## Tools this mirrors

Wazuh, Splunk, Microsoft Sentinel, and Elastic all run the same core loop
practised here: collect logs → fire an alert → investigate → write a rule
so you catch it faster next time. Learn the loop once; the tool is just
buttons.

## Next step (real home lab)

Recreate this loop for real in a free home lab — Wazuh (free) or Splunk
Free pointed at my own VMs, trigger failed logins myself, and make the
Lab 3 rule fire for real. That turns "simulated lab" into "home lab
project", with this rule and incident-note format as the proof.
