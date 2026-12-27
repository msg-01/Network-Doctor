SMB DOCTOR - PC TEST KIT
========================
Purpose: tell me exactly how Windows behaves on YOUR PC, so I can fix the last unknowns.
It is safe. Nothing is installed. Nothing is sent anywhere. It only READS settings.
(The one optional step that changes a setting asks you to type YES first, then puts it back and checks.)

BEFORE YOU START (best result)
  1. Connect your Samsung phone to the shared folder and leave it connected.
     (This lets me see "who is connected" in normal mode and in administrator mode.)

HOW TO RUN (about 3 minutes)
  1. Unzip this folder anywhere (for example the Desktop).
  2. Double-click  Run-PC-Test.bat
     - If Windows SmartScreen asks: More info -> Run anyway.
  3. Wait until it says "Normal run finished". Press Enter.
     Windows asks for administrator permission: press YES.
  4. In the administrator window it asks about the optional audit test:
     type  YES  and press Enter (recommended; it switches one Windows auditing setting on, reads it back,
     and puts it back exactly as it was). Or press Enter to skip.
  5. When it says DONE, a file  Network-Doctor-PC-Test-<date>.zip  is on your Desktop.
     Send me that zip. (Or paste the two SUMMARY.txt files that are inside it.)

WHAT IS IN THE ZIP
  normal\SUMMARY.txt, report.txt, raw\...   the run WITHOUT administrator rights
  admin\SUMMARY.txt,  report.txt, raw\...   the run WITH administrator rights
  They contain: computer name, Windows version and language, network adapter names and IP addresses,
  share names and folder paths, local account names (not passwords), who was connected, recent logon events
  (user names and IP addresses). Open the files first if you want to check; delete any line you do not want to send.

WHAT I AM CHECKING (so you know why)
  - What the Windows command "auditpol" really prints on your PC (the phone test relies on it).
  - Whether the "who is connected" list works without administrator rights.
  - Which network adapters (VPN, virtual) would be offered to the phone.
  - Whether printers appear as shares, which accounts have no password, Microsoft-account users.
  - How long the tool's own PowerShell steps take on your PC (speed).
  - The size of your Security log.

IF SOMETHING FAILS
  Send me the zip anyway (or the text in the window). Errors are useful: I expect some of them.
  If the administrator run does not start, run it by hand:
    right-click Windows PowerShell -> Run as administrator, then:
    powershell -ExecutionPolicy Bypass -File "<folder>\Network-Doctor-PC-Test.ps1"
