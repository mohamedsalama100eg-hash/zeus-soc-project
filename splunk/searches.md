# Splunk Searches

## Suricata events by type (dashboard panel)
```
index=suricata | stats count by event_type
```

## Top processes from Sysmon (dashboard panel)
```
index=windows source="*Sysmon*" EventCode=1
| rex field=_raw "(?m)^Image:\s+(?<proc>[^\r\n]+)"
| stats count by proc
| sort - count
| head 10
```

## Correlation 1: DNS burst with new processes (alert, every 5 minutes)
```
(index=suricata event_type=dns src_ip=10.10.10.2) OR (index=windows source="*Sysmon*" EventCode=1)
| bin _time span=1m
| stats count(eval(index="suricata")) as dns_requests, count(eval(index="windows")) as new_processes by _time
| where dns_requests>10 AND new_processes>3
```

## Correlation 2: Beaconing (alert, every 10 minutes)
```
index=suricata event_type=http src_ip=10.10.10.2
| eval site='http.hostname'
| sort 0 _time
| streamstats current=f last(_time) as prev_time by site
| eval delta=_time-prev_time
| stats count avg(delta) as avg_interval stdev(delta) as jitter by site
| where count>=10 AND jitter<5
```
