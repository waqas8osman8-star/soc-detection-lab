# SOC Detection Lab

This is a simulated SOC lab I worked through to practice detection and
incident investigation. One fake incident runs across all 6 labs: a
brute-force attack, a malicious Word document launching PowerShell, and C2
beaconing from the same host. I triaged the logs, investigated the alert,
wrote a detection rule, and documented the incident at the end.

Try the lab here: https://muse.ai/s/soc-detection-lab-xtk736jrpxg2xj/fIFwZOGuUobj0iZbGDQr8ICV0gWCfw0rwdMCIwTY3Bk

Everything in this lab is simulated. The logs, IPs, users, and hosts are all
made up. This is not production SOC experience, it is practice for the real
thing. I built it with AI help: I designed the labs, directed the build, and
tested every exercise myself.

## The incident

- Someone brute-forced the `a.martinez` account, a burst of failed logins
  and then a success.
- On host `WS-014`, user `r.patel` opened `Invoice_8841.docm` from
  `invo1ce-payments.example` (that is a 1 instead of an i, a fake vendor
  domain), enabled macros, and Word launched encoded PowerShell that
  connected out to an unknown external IP.
- The same host then beaconed to `cdn-sync-9.example` every 60 seconds,
  small identical packets. That regular timing is the giveaway, humans do
  not click like a metronome.

## What I did in each lab

1. Log triage (20 pts). Hunted the brute force in the auth log and picked
   out the 6 attack lines from normal typos and normal logins. Identified
   the targeted account and the source pattern.
2. Alert investigation (15 pts). Triaged the SIEM alert about Word launching
   PowerShell on WS-014. My verdict was true positive, likely malware. First
   move is isolate the host from the network, keep it powered on, and
   preserve the logs.
3. Detection engineering (20 pts). Built the brute-force rule below and
   tested it against the Lab 1 logs.
4. Network hunt (15 pts). Spotted the 60 second beaconing and connected it
   back to the same host from Lab 2.
5. Incident response (15 pts). Put the response steps in order: contain
   before cleaning, preserve evidence before rebooting, hunt everywhere
   before saying it is over.
6. Capstone (15 pts). Wrote the incident note below.

## The detection rule

```
Count failed logins, alert when the count is more than 5,
grouped by source IP and username, within 5 minutes.
```

Why these settings: alerting on 1 failure catches every password typo.
Waiting for 100 lets a patient attacker through. Grouping by source IP and
username ties the burst to one attacker going after one account, and the 5
minute window matches the burst without sweeping up a whole day of unrelated
failures. The same logic exists in real tools as Sigma rules, Splunk SPL,
KQL for Sentinel, or Wazuh rules.

## Incident note from the capstone

- Severity: High, active compromise, contained
- Scope: WS-014 and the `a.martinez` account
- Strongest evidence: failed login burst then success from 185.107.80.14,
  Word launching encoded PowerShell on WS-014, and 60 second beaconing to
  the same external IP range
- Next actions: hunt all hosts for the same IP and domain, reset the
  `a.martinez` credentials, keep WS-014 isolated until it is rebuilt, and
  monitor with the detection rule

## Why I built this

Wazuh, Splunk, Sentinel, and Elastic all work the same basic loop: collect
logs, fire an alert, investigate, then write a rule so you catch it faster
next time. I wanted to practice that loop before doing it in a real home
lab with a real SIEM.
