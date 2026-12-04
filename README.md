# Zeus Banking Trojan - SOC Diploma Project

Detection and analysis of the Zeus banking trojan using Suricata, Splunk,
Volatility and YARA, in an isolated virtual lab.

## Lab Architecture
- Victim: Windows 10 VM (VMware) with Sysmon and Splunk Universal Forwarder
- Sensor: Ubuntu 22.04 VM with Suricata, Splunk Enterprise and INetSim
- Network: VMware LAN Segment (zeusnet), with no internet access for the victim

## What was done
1. Isolated lab: victim isolated from host and internet (ping to 8.8.8.8 fails),
   fake internet provided by INetSim, clean snapshot taken before any test.
2. Suricata: custom rules in `suricata/local.rules` (sid 1000001 and 1000002),
   tested with simulated requests (POST to /gate.php, GET of /config.bin).
3. Splunk: Suricata (eve.json) and Windows/Sysmon logs ingested, a dashboard,
   and two correlation alerts (DNS burst with new processes, beaconing).
4. Volatility: baseline analysis of the clean victim memory, and analysis of the
   public zeus.vmem image (Volatility 2.6.1).
5. YARA: `yara/zeus_rules.yar`, tested on zeus.vmem and on the clean memory image.

## Key findings (zeus.vmem)
- svchost.exe (PID 856) held connections to 193.104.41.75:80
- sdra64.exe found in C:\WINDOWS\system32
- lowsec\local.ds and lowsec\user.ds artifacts found in memory strings
- Userinit value including sdra64.exe (persistence indicator)
- malfind reported suspicious regions in many processes

## Limitations
- The real Zeus sample was not executed in this lab. Suricata tests used
  simulated traffic based on documented Zeus patterns.
- Volatility and YARA results on Zeus come from the public zeus.vmem image.

## Repository structure
- suricata/  custom Suricata rules
- yara/      YARA rules
- splunk/    Splunk searches
- docs/      report and screenshots
  ## Video Walkthrough
https://youtu.be/NPeB815Bdiw
