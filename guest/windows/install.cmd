@echo off
rem VirtualCraft Guest Additions for Windows (run as administrator).
rem Installs the display driver vcdisp (test-signed: enables test signing)
rem and the agent vc-agent, which starts at every logon, plus the service
rem VirtualCraftClock (the same program), which sets the clock after a
rem snapshot was restored.

cd /d "%~dp0"
net session >nul 2>&1 || (echo Please run as administrator. & exit /b 1)

certutil -f -addstore Root VirtualCraftTest.cer >nul
certutil -f -addstore TrustedPublisher VirtualCraftTest.cer >nul
bcdedit /set testsigning on >nul

pnputil /add-driver vcdisp.inf /install

if not exist "%ProgramFiles%\VirtualCraft" mkdir "%ProgramFiles%\VirtualCraft"
sc stop VirtualCraftClock >nul 2>&1
taskkill /f /im vc-agent.exe >nul 2>&1
copy /y vc-agent.exe "%ProgramFiles%\VirtualCraft\" >nul
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v VirtualCraftAgent /t REG_SZ /d "\"%ProgramFiles%\VirtualCraft\vc-agent.exe\"" /f >nul
sc create VirtualCraftClock start= auto DisplayName= "VirtualCraft Clock" binPath= "\"%ProgramFiles%\VirtualCraft\vc-agent.exe\" --clock-service" >nul 2>&1
sc start VirtualCraftClock >nul 2>&1
start "" "%ProgramFiles%\VirtualCraft\vc-agent.exe"

echo VirtualCraft Guest Additions installed. Restart Windows to finish.
