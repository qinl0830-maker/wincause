import os, sys, json
root = sys.argv[1]
ev = os.path.join(root, "events"); os.makedirs(ev, exist_ok=True)

PROV_GUID = {
 "Microsoft-Windows-Kernel-Power": "{331c3b3a-2005-44c2-ac5e-77220c37d6b4}",
 "Microsoft-Windows-WHEA-Logger": "{c26c4f3c-3f66-4e99-8f8a-39405cfed220}",
 "Microsoft-Windows-Power-Troubleshooter": "{cdc05e28-c449-49c6-b9d2-88cf761644df}",
 "Microsoft-Windows-WER-SystemErrorReporting": "{abce23e7-de45-4366-8631-84fa6c525952}",
 "Microsoft-Windows-UserPnp": "{96f4a050-7e31-453c-88be-9634f4e02139}",
 "Microsoft-Windows-WindowsUpdateClient": "{945a8954-c147-4acd-923f-40c45405a658}",
}
def event(provider, eid, level, time, channel="System", data=None, positional=None, computer="DESKTOP-7Q2M9XK", rid=1000, srcname=None):
    g = PROV_GUID.get(provider)
    prov = f'<Provider Name="{provider}"' + (f' Guid="{g}"' if g else '') + (f' EventSourceName="{srcname}"' if srcname else '') + ' />'
    body = ""
    if data is not None:
        body = "\n  <EventData>\n" + "".join(f'    <Data Name="{k}">{v}</Data>\n' for k, v in data) + "  </EventData>"
    if positional is not None:
        body = "\n  <EventData>\n" + "".join(f'    <Data>{v}</Data>\n' for v in positional) + "  </EventData>"
    return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    {prov}
    <EventID Qualifiers="0">{eid}</EventID>
    <Version>0</Version>
    <Level>{level}</Level>
    <Task>0</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8000000000000000</Keywords>
    <TimeCreated SystemTime="{time}" />
    <EventRecordID>{rid}</EventRecordID>
    <Correlation />
    <Execution ProcessID="4" ThreadID="8" />
    <Channel>{channel}</Channel>
    <Computer>{computer}</Computer>
    <Security UserID="S-1-5-18" />
  </System>{body}
</Event>
'''

def kp41(time, code, params=("0x0","0x0","0x0","0x0"), sleep=0, pbt=0, rid=1):
    return event("Microsoft-Windows-Kernel-Power", 41, 1, time, rid=rid, data=[
        ("BugcheckCode", code), ("BugcheckParameter1", params[0]), ("BugcheckParameter2", params[1]),
        ("BugcheckParameter3", params[2]), ("BugcheckParameter4", params[3]), ("SleepInProgress", sleep),
        ("PowerButtonTimestamp", pbt), ("BootAppStatus", 0), ("Checkpoint", 0), ("ConnectedStandbyInProgress", "false"),
        ("SystemSleepTransitionsToOn", 0), ("CsEntryScenarioInstanceId", 0), ("BugcheckInfoFromEFI", "false"),
        ("CheckpointStatus", 0), ("CsEntryScenarioInstanceIdV2", 0), ("LongPowerButtonPressDetected", "false")])

def tdr(time, rid): return event("Display", 4101, 3, time, rid=rid, positional=["nvlddmkm", ""])
def whea(eid, level, time, rid): return event("Microsoft-Windows-WHEA-Logger", eid, level, time, rid=rid, data=[
    ("ErrorSource", "6"), ("ApicId", "0"), ("MCABank", "0"), ("MciStat", "0x0"), ("ErrorType", "11"),
    ("TransactionType", "256"), ("Participation", "256"), ("RequestType", "256"), ("MemorIO", "256"), ("MemHierarchyLvl", "256"), ("Timeout", "256"), ("OperationType", "256"), ("Channel", "256"), ("Length", "928"), ("RawData", "435045521002")])
def app_crash(time, rid, app="game.exe", module="nvwgf2umx.dll", exc="c0000005"):
    return event("Application Error", 1000, 2, time, channel="Application", rid=rid, data=[
        ("AppName", app), ("AppVersion", "1.4.2.0"), ("AppTimeStamp", "675a1b2c"), ("ModuleName", module),
        ("ModuleVersion", "32.0.15.6094"), ("ModuleTimeStamp", "6731f0a1"), ("ExceptionCode", exc),
        ("FaultingOffset", "0x00000000004a1f3c"), ("ProcessId", "0x2f14"), ("ProcessCreationTime", "0x1db4e9a2c3b1a00"),
        ("AppPath", "D:\\Games\\Game\\game.exe"), ("ModulePath", "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\nv_dispig.inf_amd64_1a2b3c4d5e6f7a8b\\nvwgf2umx.dll"),
        ("IntegratorReportId", "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b"), ("PackageFullName", ""), ("PackageRelativeAppId", "")])
def wer(time, rid, name, p1):
    return event("Windows Error Reporting", 1001, 4, time, channel="Application", rid=rid, positional=[
        "", "0", name, "Not available", "0", p1, "10_0_22631", "", "", "", "", "", "", "", "",
        "C:\\WINDOWS\\LiveKernelReports\\WATCHDOG-20261215-0212.dmp", "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\Kernel_141_abc",
        "", "8c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5", "268435456", "", "0", "0"])
def bugcheck1001(time, rid, text, dump):
    return event("Microsoft-Windows-WER-SystemErrorReporting", 1001, 2, time, rid=rid, srcname="BugCheck",
                 data=[("param1", text), ("param2", dump), ("param3", "9d3c0e11-2b4a-4c5d-9e6f-7a8b9c0d1e2f")])
def dirty(time, rid): return event("EventLog", 6008, 2, time, rid=rid, positional=["2:13:39 AM", "12/15/2026", "", "", "41211", "", "", "E9070C00..."])
def wake(time, rid, src, srctype="0"):
    return event("Microsoft-Windows-Power-Troubleshooter", 1, 4, time, rid=rid, data=[
        ("SleepTime", "2026-12-16T22:30:11.1234567Z"), ("WakeTime", time), ("SleepDuration", "1204"), ("WakeDuration", "981"),
        ("DriverInitDuration", "512"), ("BiosInitDuration", "1033"), ("HiberWriteDuration", "0"), ("HiberReadDuration", "0"),
        ("HiberPagesWritten", "0"), ("Attributes", "2240"), ("TargetState", "4"), ("EffectiveState", "4"),
        ("WakeSourceType", srctype), ("WakeSourceTextLength", str(len(src))), ("WakeSourceText", src),
        ("WakeTimerOwnerLength", "0"), ("WakeTimerContextLength", "0"), ("NoMultiStageResumeReason", "0"),
        ("WakeTimerOwner", ""), ("WakeTimerContext", "")])
def userpnp(time, rid):
    return event("Microsoft-Windows-UserPnp", 20001, 4, time, rid=rid, data=[
        ("DeviceInstanceID", "PCI\\VEN_10DE&amp;DEV_2684&amp;SUBSYS_16F110DE&amp;REV_A1\\4&amp;2c2b3a5d&amp;0&amp;0008"),
        ("DriverName", "oem45.inf"), ("DriverVersion", "32.0.15.6094"), ("DriverProvider", "NVIDIA"), ("Status", "0")])
def wu(time, rid, title, ok=True):
    return event("Microsoft-Windows-WindowsUpdateClient", 19 if ok else 20, 4 if ok else 2, time, rid=rid, data=[
        ("updateTitle", title), ("updateGuid", "{0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d}"), ("updateRevisionNumber", "1")])
def ms(eid, time, rid, reason):
    return event("Microsoft-Windows-Kernel-Power", eid, 4, time, rid=rid, data=[("Reason", reason)])

# --- single-event fixtures
w = lambda name, s: open(os.path.join(ev, name), "w", encoding="utf-8").write(s)
w("kp41_zero.xml", kp41("2026-12-16T23:40:05.3311092Z", 0, rid=50001))
w("kp41_button.xml", kp41("2026-12-16T23:41:05.0000000Z", 0, pbt="133790000000000000", rid=50002))
w("kp41_nonzero.xml", kp41("2026-12-15T02:15:30.5000000Z", 278, ("0xffffc30b4c5f2010", "0xfffff80008123456", "0xffffffffc000009a", "0x4"), rid=50003))
w("kp41_9f_sleep.xml", kp41("2026-12-14T07:02:11.0000000Z", 159, ("0x3", "0xffffa50c3e1c2060", "0xfffff80a3a4ff750", "0xffffa50c4a6b18a0"), sleep=4, rid=50004))
w("tdr_4101.xml", tdr("2026-12-15T02:05:10.0000000Z", 50005))
w("whea_18_fatal.xml", whea(18, 2, "2026-12-13T19:22:00.0000000Z", 50006))
w("whea_19_corrected.xml", whea(19, 3, "2026-12-16T10:00:00.0000000Z", 50007))
w("app_crash_1000.xml", app_crash("2026-12-15T02:11:30.0000000Z", 50008))
w("app_crash_1000_positional.xml", event("Application Error", 1000, 2, "2026-12-15T09:00:00.0000000Z", channel="Application", rid=50009,
    positional=["editor.exe", "2.0.0.0", "65a1b2c3", "ntdll.dll", "10.0.22621.4541", "a1b2c3d4", "c0000374", "0x0000000000103e49", "0x1a2c", "0x01db4e9a2c3b1a00", "C:\\Program Files\\Editor\\editor.exe", "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", "1f2e3d4c-5b6a-4789-8a9b-0c1d2e3f4a5b", "", ""]))
w("wer_livekernel_141.xml", wer("2026-12-15T02:12:00.0000000Z", 50010, "LiveKernelEvent", "141"))
w("bugcheck_1001.xml", bugcheck1001("2026-12-15T02:16:10.0000000Z", 50011, "0x00000116 (0xffffc30b4c5f2010, 0xfffff80008123456, 0xffffffffc000009a, 0x0000000000000004)", "C:\\WINDOWS\\Minidump\\121526-9171-01.dmp"))
w("power_troubleshooter_1.xml", wake("2026-12-17T03:12:44.0000000Z", 50012, "Device -USB Composite Device"))
w("userpnp_20001.xml", userpnp("2026-12-14T20:00:00.0000000Z", 50013))

# --- multi-event scenario (wevtutil style, no root, with XML decl and one broken record)
scenario = [
  wu("2026-12-14T03:10:00.0000000Z", 1, "2026-12 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5099999)"),
  userpnp("2026-12-14T20:00:00.0000000Z", 2),
  tdr("2026-12-15T02:05:10.0000000Z", 3), tdr("2026-12-15T02:07:44.0000000Z", 4), tdr("2026-12-15T02:10:02.0000000Z", 5),
  app_crash("2026-12-15T02:11:30.0000000Z", 6),
  wer("2026-12-15T02:12:00.0000000Z", 7, "LiveKernelEvent", "141"),
  kp41("2026-12-15T02:15:30.5000000Z", 278, ("0xffffc30b4c5f2010", "0xfffff80008123456", "0xffffffffc000009a", "0x4"), rid=8),
  dirty("2026-12-15T02:15:41.0000000Z", 9),
  bugcheck1001("2026-12-15T02:16:10.0000000Z", 10, "0x00000116 (0xffffc30b4c5f2010, 0xfffff80008123456, 0xffffffffc000009a, 0x0000000000000004)", "C:\\WINDOWS\\Minidump\\121526-9171-01.dmp"),
] + [whea(19, 3, f"2026-12-16T10:{m:02d}:00.0000000Z", 20 + i) for i, m in enumerate([0, 5, 10, 15, 20, 25])] + [
  ms(506, "2026-12-16T22:30:11.0000000Z", 30, "12"),
  wake("2026-12-16T22:50:15.0000000Z", 31, "Device -USB Composite Device"),
  ms(507, "2026-12-16T22:50:15.5000000Z", 32, "31"),
  kp41("2026-12-16T23:40:05.3311092Z", 0, rid=33),
  dirty("2026-12-16T23:40:06.0000000Z", 34),
  wake("2026-12-17T03:12:44.0000000Z", 35, "Unknown"),
  # outside the 7-day window
  tdr("2026-12-01T10:00:00.0000000Z", 36),
]
broken = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="X"/><EventID>oops</EventID></System></Event>\n'
with open(os.path.join(ev, "scenario_wevtutil.xml"), "w", encoding="utf-8") as f:
    f.write('<?xml version="1.0" encoding="UTF-8"?>\n')
    for i, e in enumerate(scenario):
        f.write(e)
        if i == 5: f.write(broken)
print("events ok", len(scenario))

# --- SleepStudy synthetic report
ss = {
 "SystemInformation": {"ComputerName": "LAPTOP-8H3K2P1", "OSBuild": "22631", "Platform": "Modern Standby"},
 "Battery": {"DesignCapacity": 57000, "FullChargeCapacity": 52000},
 "ScenarioInstances": [
   {"Type": "Screen Off", "StartTimeLocal": "2026-12-16T22:30:11", "DurationSeconds": 3600,
    "HwDripsPercent": 96.5, "SwDripsPercent": 97.0, "EnergyDrainMWh": -520, "FullChargeCapacity": 52000,
    "TopOffenders": [{"Name": "Wi-Fi adapter (Intel(R) Wi-Fi 6E AX211)", "Type": "Device", "ActivePercent": 2.1, "ActiveTimeSeconds": 75}]},
   {"Type": "Screen Off", "StartTimeLocal": "2026-12-16T23:45:00", "DurationSeconds": 25200,
    "HwDripsPercent": 31.0, "SwDripsPercent": 34.5, "EnergyDrainMWh": -9100, "FullChargeCapacity": 52000,
    "TopOffenders": [
      {"Name": "Microsoft Teams (ms-teams.exe)", "Type": "Process", "ActivePercent": 58.0, "ActiveTimeSeconds": 14616},
      {"Name": "Realtek USB GbE Family Controller", "Type": "Device", "ActivePercent": 41.0, "ActiveTimeSeconds": 10332},
      {"Name": "Wi-Fi adapter (Intel(R) Wi-Fi 6E AX211)", "Type": "Device", "ActivePercent": 12.0, "ActiveTimeSeconds": 3024}]},
   {"Type": "Active", "StartTimeLocal": "2026-12-17T07:00:00", "DurationSeconds": 7200, "EnergyDrainMWh": -15000}
 ]
}
html = f'''<!DOCTYPE html>
<!-- Synthetic fixture modelled on the general structure of a powercfg /sleepstudy report.
     NOT a real report: field names are assumptions and must be validated on real Windows 11 output. -->
<html><head><meta charset="utf-8"><title>System Power Report</title>
<script type="text/javascript">
  // Report data
  var LocalSprData = {json.dumps(ss, indent=1)};
  function render() {{ if (LocalSprData) {{ /* ... */ }} }}
</script></head>
<body><h1>System Power Report</h1><table class="session"><tr><td>Screen Off</td></tr></table></body></html>
'''
os.makedirs(os.path.join(root, "sleepstudy"), exist_ok=True)
open(os.path.join(root, "sleepstudy", "modern_standby_synthetic.html"), "w", encoding="utf-8").write(html)
print("sleepstudy ok")
