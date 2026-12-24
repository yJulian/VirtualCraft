//! Unattended installation media: `autounattend.xml` for Windows 10/11 and
//! cloud-init `autoinstall` data for Ubuntu, packed into a small ISO 9660
//! image that the VM gets as a second CD-ROM.
//!
//! Limits worth knowing:
//! * Windows picks the edition through the product key. Without a key the
//!   generic Windows 10/11 Pro installation key is used (it installs Pro,
//!   the system stays unactivated). Installation media without a Pro image
//!   (e.g. Home-only or LTSC) need their own key.
//! * Windows setup wipes disk 0 completely.
//! * The Ubuntu live ISO asks "Continue with autoinstall?" once, because the
//!   native VMM cannot add `autoinstall` to the ISO's kernel command line.
//!   Everything else (identity, storage, packages) comes from the data disc.

use anyhow::{bail, Result};
use sha2::{Digest, Sha512};

use crate::iso9660::IsoBuilder;

/// Generic Windows 10/11 Pro installation key (published by Microsoft; it
/// selects the edition but does not activate).
pub const GENERIC_PRO_KEY: &str = "VK7JG-NPHTM-C97JM-9MPGT-3V66T";

/// Defaults taken from the host.
#[derive(Debug, Clone, PartialEq)]
pub struct HostDefaults {
    pub user: String,
    /// BCP 47 name, e.g. `de-DE`.
    pub locale: String,
    /// Windows input locale, e.g. `0407:00000407`.
    pub keyboard: String,
    /// Windows time zone id, e.g. `W. Europe Standard Time`.
    pub time_zone: String,
}

impl HostDefaults {
    pub fn detect() -> Self {
        let user = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default();
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut d = HostDefaults { user, locale: "en-US".into(), keyboard: "0409:00000409".into(), time_zone: "UTC".into() };
        #[cfg(windows)]
        host::fill(&mut d);
        d
    }
}

#[cfg(windows)]
mod host {
    use super::HostDefaults;

    #[repr(C)]
    struct SystemTime([u16; 8]);

    #[repr(C)]
    struct DynamicTimeZone {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
        key_name: [u16; 128],
        dynamic_disabled: u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultLocaleName(name: *mut u16, len: i32) -> i32;
        fn GetDynamicTimeZoneInformation(info: *mut DynamicTimeZone) -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetKeyboardLayoutNameW(klid: *mut u16) -> i32;
    }

    fn text(buf: &[u16]) -> String {
        String::from_utf16_lossy(&buf[..buf.iter().position(|c| *c == 0).unwrap_or(buf.len())])
    }

    pub fn fill(d: &mut HostDefaults) {
        // SAFETY: plain Win32 calls writing into buffers of the documented size.
        unsafe {
            let mut loc = [0u16; 85];
            if GetUserDefaultLocaleName(loc.as_mut_ptr(), loc.len() as i32) > 0 {
                let s = text(&loc);
                if !s.is_empty() {
                    d.locale = s;
                }
            }
            let mut kl = [0u16; 9];
            if GetKeyboardLayoutNameW(kl.as_mut_ptr()) != 0 {
                let klid = text(&kl);
                if klid.len() == 8 {
                    d.keyboard = format!("{}:{}", &klid[4..], klid);
                }
            }
            let mut tz: DynamicTimeZone = std::mem::zeroed();
            GetDynamicTimeZoneInformation(&mut tz);
            let key = text(&tz.key_name);
            if !key.is_empty() {
                d.time_zone = key;
            }
        }
    }
}

// ------------------------------------------------------------- validation

/// Checks a Windows account name.
pub fn validate_windows_user(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 20 {
        return Err("The user name needs 1 to 20 characters".into());
    }
    if name.chars().any(|c| c.is_control() || "/\\[]:;|=,+*?<>\"@".contains(c)) || name.chars().all(|c| c == '.' || c == ' ') {
        return Err("The user name contains characters Windows does not allow".into());
    }
    if ["administrator", "guest", "defaultaccount"].contains(&name.to_lowercase().as_str()) {
        return Err("Choose a user name other than a built-in account".into());
    }
    Ok(())
}

/// Checks a Linux user name.
pub fn validate_linux_user(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok && name != "root" {
        Ok(())
    } else {
        Err("The user name needs lowercase letters, digits, - or _ (not root)".into())
    }
}

/// Checks a NetBIOS computer name (Windows) or host name (`max` = 15 / 63).
pub fn validate_computer_name(name: &str, max: usize) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= max
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.chars().all(|c| c.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(format!("The computer name needs 1 to {max} letters, digits or - (not only digits)"))
    }
}

/// Turns a VM name into a valid computer name (letters, digits, hyphens).
pub fn sanitize_computer_name(vm_name: &str, max: usize) -> String {
    let mut s: String = vm_name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    s = s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    s.truncate(max);
    let s = s.trim_matches('-').to_string();
    if s.is_empty() || s.chars().all(|c| c.is_ascii_digit()) {
        format!("PC-{s}").trim_end_matches('-').chars().take(max).collect()
    } else {
        s
    }
}

// ------------------------------------------------------------- Windows

#[derive(Debug, Clone)]
pub struct WindowsSetup {
    pub user: String,
    pub password: String,
    pub full_name: Option<String>,
    pub computer_name: String,
    /// BCP 47 locale (`de-DE`).
    pub locale: String,
    /// `0407:00000407`.
    pub keyboard: String,
    pub time_zone: String,
    pub product_key: Option<String>,
    /// GPT/UEFI layout; false = MBR/BIOS.
    pub uefi: bool,
    /// Windows 11 (needs the BypassNRO value for the local account).
    pub windows11: bool,
    /// Add the LabConfig bypasses (only when the VM has no TPM).
    pub bypass_hardware_checks: bool,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// The `autounattend.xml` for Windows 10/11.
pub fn windows_autounattend(w: &WindowsSetup) -> String {
    let key = w.product_key.as_deref().filter(|k| !k.trim().is_empty()).unwrap_or(GENERIC_PRO_KEY);
    let full = w.full_name.as_deref().filter(|n| !n.trim().is_empty()).unwrap_or(&w.user);
    let loc = esc(&w.locale);
    let intl = || {
        format!(
            "<InputLocale>{kb}</InputLocale><SystemLocale>{loc}</SystemLocale><UILanguage>{loc}</UILanguage><UserLocale>{loc}</UserLocale>",
            kb = esc(&w.keyboard)
        )
    };
    let (partitions, modify, install_to) = if w.uefi {
        (
            "<CreatePartition wcm:action=\"add\"><Order>1</Order><Type>EFI</Type><Size>100</Size></CreatePartition>\
             <CreatePartition wcm:action=\"add\"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>\
             <CreatePartition wcm:action=\"add\"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>",
            "<ModifyPartition wcm:action=\"add\"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>\
             <ModifyPartition wcm:action=\"add\"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>\
             <ModifyPartition wcm:action=\"add\"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>",
            3,
        )
    } else {
        (
            "<CreatePartition wcm:action=\"add\"><Order>1</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>",
            "<ModifyPartition wcm:action=\"add\"><Order>1</Order><PartitionID>1</PartitionID><Active>true</Active><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>",
            1,
        )
    };
    let lab = if w.bypass_hardware_checks {
        let cmds = ["BypassTPMCheck", "BypassSecureBootCheck", "BypassRAMCheck", "BypassCPUCheck"];
        let items: String = cmds
            .iter()
            .enumerate()
            .map(|(i, v)| {
                format!(
                    "<RunSynchronousCommand wcm:action=\"add\"><Order>{}</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v {v} /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>",
                    i + 1
                )
            })
            .collect();
        format!("<RunSynchronous>{items}</RunSynchronous>")
    } else {
        String::new()
    };
    let bypass_nro = if w.windows11 {
        "<RunSynchronousCommand wcm:action=\"add\"><Order>1</Order><Path>reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>"
    } else {
        ""
    };
    let tz = esc(&w.time_zone);
    let pw = esc(&w.password);
    let user = esc(&w.user);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      {intl_pe}<SetupUILanguage><UILanguage>{loc}</UILanguage></SetupUILanguage>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <WillShowUI>OnError</WillShowUI>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>{partitions}</CreatePartitions>
          <ModifyPartitions>{modify}</ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallTo><DiskID>0</DiskID><PartitionID>{install_to}</PartitionID></InstallTo>
          <WillShowUI>OnError</WillShowUI>
        </OSImage>
      </ImageInstall>
      {lab}
      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>{full}</FullName>
        <Organization>VirtualCraft</Organization>
        <ProductKey><Key>{key}</Key><WillShowUI>OnError</WillShowUI></ProductKey>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>{computer}</ComputerName>
      <TimeZone>{tz}</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <RunSynchronous>{bypass_nro}</RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      {intl_oobe}
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{user}</Name>
            <DisplayName>{full}</DisplayName>
            <Group>Administrators</Group>
            <Password><Value>{pw}</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>{user}</Username>
        <Password><Value>{pw}</Value><PlainText>true</PlainText></Password>
      </AutoLogon>
      <TimeZone>{tz}</TimeZone>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>VirtualCraft guest agent</Description>
          <CommandLine>powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-PSDrive -PSProvider FileSystem | Where-Object {{ Test-Path (Join-Path $_.Root 'vc-install.cmd') }} | Select-Object -First 1 | ForEach-Object {{ cmd /c (Join-Path $_.Root 'vc-install.cmd') }}"</CommandLine>
        </SynchronousCommand>
        <SynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Description>VirtualCraft setup done</Description>
          <CommandLine>{done_cmd}</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"#,
        intl_pe = intl(),
        intl_oobe = intl(),
        computer = esc(&w.computer_name),
        full = esc(full),
        done_cmd = esc(WINDOWS_DONE_COMMAND),
    )
}

/// Last first-logon step: leaves the marker that vc-agent reports to the host
/// as `vc.setup.done` (the host then ejects the setup disc).
const WINDOWS_DONE_COMMAND: &str = "powershell -NoProfile -ExecutionPolicy Bypass -Command \"New-Item -ItemType Directory -Force $env:ProgramData\\VirtualCraft | Out-Null; Set-Content $env:ProgramData\\VirtualCraft\\setup-done done\"";

/// The RPCI request of vc-agent (Windows) once the marker exists.
pub const SETUP_DONE_REQUEST: &str = "vc.setup.done";
/// The same signal from Linux: `vmware-rpctool "info-set guestinfo.vc.setup done"`.
pub const SETUP_DONE_INFO_KEY: &str = "guestinfo.vc.setup";

/// Where the Easy-install disc lives inside a VM bundle.
pub const SETUP_DISC: &str = "unattend/unattend.iso";

/// What the host does once the guest reports the end of the installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupDiscRemoval {
    /// Index among the VM's CD/DVD drives (for the media change).
    pub drive: usize,
    /// The disc file as written in the config.
    pub file: std::path::PathBuf,
}

fn is_setup_disc(d: &crate::Disk) -> bool {
    d.cdrom && d.file.to_string_lossy().replace('\\', "/").ends_with(SETUP_DISC)
}

/// Removes the setup disc from `cfg` (unless `unattend.keep_media`). Returns
/// which drive to eject and which file to delete, or `None` if there is
/// nothing to do. Drive numbering mirrors the VMM: an installation ISO that
/// boots first is drive 0, then the CD/DVDs in disk order.
pub fn take_setup_disc(cfg: &mut crate::VmConfig) -> Option<SetupDiscRemoval> {
    if cfg.unattend.keep_media {
        return None;
    }
    let pos = cfg.disks.iter().position(is_setup_disc)?;
    let iso_first = cfg.boot.iso.is_some() && cfg.boot.kernel.is_none() && cfg.boot.order == crate::BootOrder::CdromFirst;
    let drive = cfg.disks[..pos].iter().filter(|d| d.cdrom).count() + usize::from(iso_first);
    let disk = cfg.disks.remove(pos);
    Some(SetupDiscRemoval { drive, file: disk.file })
}

/// Script on the setup disc: installs the guest additions from another disc
/// if one is attached, else the agent bundled on this disc.
const VC_INSTALL_CMD: &str = "@echo off\r\n\
rem VirtualCraft: install the guest agent after the first logon.\r\n\
for %%d in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do if exist %%d:\\install.cmd if exist %%d:\\vc-agent.exe (\r\n\
  call %%d:\\install.cmd\r\n\
  goto :eof\r\n\
)\r\n\
if exist \"%~dp0vc-agent.exe\" (\r\n\
  if not exist \"%ProgramFiles%\\VirtualCraft\" mkdir \"%ProgramFiles%\\VirtualCraft\"\r\n\
  copy /y \"%~dp0vc-agent.exe\" \"%ProgramFiles%\\VirtualCraft\\\" >nul\r\n\
  reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v VirtualCraftAgent /t REG_SZ /d \"\\\"%ProgramFiles%\\VirtualCraft\\vc-agent.exe\\\"\" /f >nul\r\n\
  sc create VirtualCraftClock start= auto DisplayName= \"VirtualCraft Clock\" binPath= \"\\\"%ProgramFiles%\\VirtualCraft\\vc-agent.exe\\\" --clock-service\" >nul 2>&1\r\n\
  sc start VirtualCraftClock >nul 2>&1\r\n\
  start \"\" \"%ProgramFiles%\\VirtualCraft\\vc-agent.exe\"\r\n\
)\r\n";

/// The files of the Windows setup disc.
pub fn windows_files(w: &WindowsSetup, agent_exe: Option<Vec<u8>>) -> Vec<(String, Vec<u8>)> {
    let mut v = vec![
        ("autounattend.xml".to_string(), windows_autounattend(w).into_bytes()),
        ("vc-install.cmd".to_string(), VC_INSTALL_CMD.as_bytes().to_vec()),
    ];
    if let Some(a) = agent_exe {
        v.push(("vc-agent.exe".to_string(), a));
    }
    v
}

// ------------------------------------------------------------- Ubuntu

#[derive(Debug, Clone)]
pub struct UbuntuSetup {
    pub user: String,
    pub password: String,
    pub full_name: Option<String>,
    pub hostname: String,
    /// `en_US.UTF-8`
    pub locale: String,
    /// Keyboard layout (`us`, `de`, ...).
    pub keyboard_layout: String,
    /// IANA time zone; `None` keeps the installer default.
    pub time_zone: Option<String>,
    pub desktop: bool,
    pub ssh: bool,
}

impl UbuntuSetup {
    /// Locale, keyboard and time zone derived from the host defaults.
    pub fn from_host(h: &HostDefaults) -> (String, String, Option<String>) {
        let lang = h.locale.split(['-', '_']).next().unwrap_or("en").to_lowercase();
        let region = h.locale.split('-').nth(1).map(str::to_uppercase).filter(|r| r.len() == 2);
        let locale = match region {
            Some(r) => format!("{lang}_{r}.UTF-8"),
            None => "en_US.UTF-8".into(),
        };
        let layout = match lang.as_str() {
            "de" | "fr" | "es" | "it" | "pt" | "nl" | "sv" | "da" | "fi" | "pl" | "cs" | "hu" | "ru" | "tr" => lang.clone(),
            "nb" | "no" => "no".into(),
            "en" if h.locale.ends_with("GB") => "gb".into(),
            _ => "us".into(),
        };
        let tz = match h.time_zone.as_str() {
            "W. Europe Standard Time" => "Europe/Berlin",
            "Central Europe Standard Time" | "Central European Standard Time" => "Europe/Budapest",
            "Romance Standard Time" => "Europe/Paris",
            "GMT Standard Time" => "Europe/London",
            "E. Europe Standard Time" | "FLE Standard Time" => "Europe/Helsinki",
            "Russian Standard Time" => "Europe/Moscow",
            "Eastern Standard Time" => "America/New_York",
            "Central Standard Time" => "America/Chicago",
            "Mountain Standard Time" => "America/Denver",
            "Pacific Standard Time" => "America/Los_Angeles",
            "Tokyo Standard Time" => "Asia/Tokyo",
            "China Standard Time" => "Asia/Shanghai",
            "India Standard Time" => "Asia/Kolkata",
            "AUS Eastern Standard Time" => "Australia/Sydney",
            "UTC" => "Etc/UTC",
            _ => "",
        };
        (locale, layout, (!tz.is_empty()).then(|| tz.to_string()))
    }
}

const CRYPT_ALPHABET: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn repeat_to(block: &[u8; 64], len: usize) -> Vec<u8> {
    block.iter().cycle().take(len).copied().collect()
}

/// glibc `crypt` scheme `$6$` (SHA-512, 5000 rounds) with a given salt.
pub fn sha512_crypt_with_salt(password: &str, salt: &str) -> String {
    let pw = password.as_bytes();
    let salt: String = salt.chars().take(16).collect();
    let salt_b = salt.as_bytes();
    let b = sha512(&[pw, salt_b, pw]);
    let mut a = Vec::new();
    a.extend(pw);
    a.extend(salt_b);
    a.extend(repeat_to(&b, pw.len()));
    let mut n = pw.len();
    while n > 0 {
        if n & 1 == 1 {
            a.extend(b);
        } else {
            a.extend(pw);
        }
        n >>= 1;
    }
    let mut digest = sha512(&[&a]);
    let dp = {
        let mut x = Vec::new();
        for _ in 0..pw.len() {
            x.extend(pw);
        }
        sha512(&[&x])
    };
    let p = repeat_to(&dp, pw.len());
    let ds = {
        let mut x = Vec::new();
        for _ in 0..(16 + digest[0] as usize) {
            x.extend(salt_b);
        }
        sha512(&[&x])
    };
    let s = repeat_to(&ds, salt_b.len());
    for i in 0..5000 {
        let mut c = Vec::new();
        if i & 1 == 1 {
            c.extend(&p);
        } else {
            c.extend(digest);
        }
        if i % 3 != 0 {
            c.extend(&s);
        }
        if i % 7 != 0 {
            c.extend(&p);
        }
        if i & 1 == 1 {
            c.extend(digest);
        } else {
            c.extend(&p);
        }
        digest = sha512(&[&c]);
    }
    let mut out = format!("$6${salt}$");
    let mut enc = |b2: u8, b1: u8, b0: u8, n: usize| {
        let mut v = (b2 as u32) << 16 | (b1 as u32) << 8 | b0 as u32;
        for _ in 0..n {
            out.push(CRYPT_ALPHABET[(v & 0x3f) as usize] as char);
            v >>= 6;
        }
    };
    const ORDER: [(usize, usize, usize); 21] = [
        (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48),
        (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13),
        (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41),
    ];
    for (x, y, z) in ORDER {
        enc(digest[x], digest[y], digest[z], 4);
    }
    enc(0, 0, digest[63], 2);
    out
}

/// `$6$` hash with a random salt.
pub fn sha512_crypt(password: &str) -> String {
    let raw = uuid::Uuid::new_v4().to_u128_le();
    let salt: String = (0..16).map(|i| CRYPT_ALPHABET[((raw >> (i * 6)) & 0x3f) as usize] as char).collect();
    sha512_crypt_with_salt(password, &salt)
}

pub(crate) fn yaml(s: &str) -> String {
    // A JSON string is a valid double-quoted YAML scalar.
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// The cloud-init `user-data` with an `autoinstall` section (Subiquity, 24.04+).
pub fn ubuntu_user_data(u: &UbuntuSetup, password_hash: &str) -> String {
    let real = u.full_name.as_deref().filter(|n| !n.trim().is_empty()).unwrap_or(&u.user);
    let mut s = String::from("#cloud-config\nautoinstall:\n  version: 1\n");
    s += &format!("  locale: {}\n", yaml(&u.locale));
    s += &format!("  keyboard:\n    layout: {}\n", yaml(&u.keyboard_layout));
    if let Some(tz) = &u.time_zone {
        s += &format!("  timezone: {}\n", yaml(tz));
    }
    s += &format!(
        "  identity:\n    hostname: {}\n    username: {}\n    realname: {}\n    password: {}\n",
        yaml(&u.hostname),
        yaml(&u.user),
        yaml(real),
        yaml(password_hash)
    );
    s += "  storage:\n    layout:\n      name: direct\n";
    if u.ssh {
        s += "  ssh:\n    install-server: true\n    allow-pw: true\n";
    }
    s += &format!("  packages:\n    - {}\n", if u.desktop { "open-vm-tools-desktop" } else { "open-vm-tools" });
    s += "  shutdown: reboot\n";
    // A first-boot unit in the installed system reports the end of the
    // installation to the host through open-vm-tools' RPC tool.
    let lines: Vec<String> = UBUNTU_UNIT_LINES.iter().map(|l| format!("'{l}'")).collect();
    let write_unit = format!("printf '%s\\n' {} > /target/etc/systemd/system/vc-setup-done.service", lines.join(" "));
    let enable_unit = "curtin in-target --target=/target -- systemctl enable vc-setup-done.service";
    s += &format!("  late-commands:\n    - {}\n    - {}\n", yaml(&write_unit), yaml(enable_unit));
    s
}

/// Unit file of the first-boot notification (no quotes or `%` inside; the
/// `\x20` keeps the RPC request one argument).
const UBUNTU_UNIT_LINES: [&str; 12] = [
    "[Unit]",
    "Description=Tell VirtualCraft that the installation is done",
    "After=open-vm-tools.service",
    "[Service]",
    "Type=oneshot",
    "ExecStart=/usr/bin/vmware-rpctool info-set\\x20guestinfo.vc.setup\\x20done",
    "ExecStartPost=/usr/bin/systemctl disable vc-setup-done.service",
    "Restart=on-failure",
    "RestartSec=10",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
];

/// The files of the NoCloud data disc (volume label `CIDATA`).
pub fn ubuntu_files(u: &UbuntuSetup) -> Vec<(String, Vec<u8>)> {
    let hash = sha512_crypt(&u.password);
    vec![("user-data".to_string(), ubuntu_user_data(u, &hash).into_bytes()), ("meta-data".to_string(), Vec::new())]
}

/// Packs files into an ISO image.
pub fn build_iso(label: &str, files: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>> {
    if files.is_empty() {
        bail!("no files for the setup disc");
    }
    let mut b = IsoBuilder::new(label);
    for (name, data) in files {
        b.add_file(&name, data);
    }
    b.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windows(uefi: bool, lab: bool) -> WindowsSetup {
        WindowsSetup {
            user: "Jule & <Co>".into(),
            password: "p\"w&<1>".into(),
            full_name: None,
            computer_name: "VC-TEST".into(),
            locale: "de-DE".into(),
            keyboard: "0407:00000407".into(),
            time_zone: "W. Europe Standard Time".into(),
            product_key: None,
            uefi,
            windows11: true,
            bypass_hardware_checks: lab,
        }
    }

    /// Minimal well-formedness check: balanced tags, attributes quoted, no stray `&`/`<` in text.
    fn check_xml(xml: &str) {
        let body = xml.split_once("?>").unwrap().1;
        let mut stack: Vec<String> = Vec::new();
        let mut rest = body;
        while let Some(i) = rest.find('<') {
            let text = &rest[..i];
            assert!(!text.contains('>'), "stray > in text");
            let mut t = text;
            while let Some(a) = t.find('&') {
                let end = t[a..].find(';').expect("unterminated entity");
                assert!(["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"].contains(&&t[a..a + end + 1]));
                t = &t[a + end + 1..];
            }
            let j = rest[i..].find('>').expect("unterminated tag") + i;
            let tag = &rest[i + 1..j];
            assert!(!tag[1..].contains('<'));
            assert_eq!(tag.matches('"').count() % 2, 0);
            let name: String = tag.trim_start_matches('/').chars().take_while(|c| !c.is_whitespace() && *c != '/').collect();
            if let Some(close) = tag.strip_prefix('/') {
                assert_eq!(stack.pop().as_deref(), Some(close.trim()), "mismatched </{close}>");
            } else if !tag.ends_with('/') {
                stack.push(name);
            }
            rest = &rest[j + 1..];
        }
        assert!(stack.is_empty(), "unclosed: {stack:?}");
    }

    #[test]
    fn autounattend_is_well_formed() {
        for (uefi, lab) in [(true, false), (false, true)] {
            let x = windows_autounattend(&windows(uefi, lab));
            check_xml(&x);
            assert!(x.contains("<Value>p&quot;w&amp;&lt;1&gt;</Value>"));
            assert!(x.contains(GENERIC_PRO_KEY));
            assert!(x.contains("<Name>Jule &amp; &lt;Co&gt;</Name>"));
            assert_eq!(x.contains("<Type>EFI</Type>"), uefi);
            assert_eq!(x.contains("LabConfig"), lab);
            assert!(x.contains("BypassNRO"));
            assert!(x.contains("<InputLocale>0407:00000407</InputLocale>"));
        }
    }

    #[test]
    fn windows_reports_setup_done() {
        let x = windows_autounattend(&windows(true, false));
        assert!(x.contains("<Order>2</Order>"));
        assert!(x.contains("ProgramData\\VirtualCraft\\setup-done"));
        // The marker step comes after the agent installation.
        assert!(x.find("vc-install.cmd").unwrap() < x.find("setup-done").unwrap());
    }

    #[test]
    fn ubuntu_reports_setup_done() {
        let u = UbuntuSetup {
            user: "u".into(),
            password: "p".into(),
            full_name: None,
            hostname: "h".into(),
            locale: "en_US.UTF-8".into(),
            keyboard_layout: "us".into(),
            time_zone: None,
            desktop: false,
            ssh: true,
        };
        let y = ubuntu_user_data(&u, "hash");
        assert!(y.contains("  late-commands:\n"));
        assert!(y.contains("vmware-rpctool info-set\\\\x20guestinfo.vc.setup\\\\x20done"));
        assert!(y.contains("systemctl enable vc-setup-done.service"));
        assert!(y.lines().all(|l| !l.contains('\t')));
        assert!("guestinfo.vc.setup".starts_with(SETUP_DONE_INFO_KEY));
    }

    fn cfg_with_disc(iso_first: bool, other_cd: bool) -> crate::VmConfig {
        let mut cfg = crate::VmConfig::new("t", crate::OsType::Windows);
        let disk = |f: &str, cdrom| crate::Disk {
            file: f.into(),
            format: crate::DiskFormat::Raw,
            interface: crate::DiskInterface::Sata,
            readonly: cdrom,
            cdrom,
            limit: Default::default(),
        };
        cfg.disks.push(disk("disks/disk0.img", false));
        if other_cd {
            cfg.disks.push(disk("tools.iso", true));
        }
        cfg.disks.push(disk("unattend/unattend.iso", true));
        if iso_first {
            cfg.boot.iso = Some("install.iso".into());
            cfg.boot.order = crate::BootOrder::CdromFirst;
        }
        cfg
    }

    #[test]
    fn setup_disc_is_removed_from_the_config() {
        let mut cfg = cfg_with_disc(true, false);
        let r = take_setup_disc(&mut cfg).unwrap();
        assert_eq!(r, SetupDiscRemoval { drive: 1, file: "unattend/unattend.iso".into() });
        assert_eq!(cfg.disks.len(), 1);
        assert!(take_setup_disc(&mut cfg).is_none());
        let mut cfg = cfg_with_disc(true, true);
        assert_eq!(take_setup_disc(&mut cfg).unwrap().drive, 2);
        let mut cfg = cfg_with_disc(false, false);
        assert_eq!(take_setup_disc(&mut cfg).unwrap().drive, 0);
    }

    #[test]
    fn keep_media_keeps_the_disc() {
        let mut cfg = cfg_with_disc(true, false);
        cfg.unattend.keep_media = true;
        assert!(take_setup_disc(&mut cfg).is_none());
        assert_eq!(cfg.disks.len(), 2);
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(text.contains("keep_media = true"));
        let back: crate::VmConfig = toml::from_str(&text).unwrap();
        assert!(back.unattend.keep_media);
        cfg.unattend.keep_media = false;
        assert!(!toml::to_string_pretty(&cfg).unwrap().contains("unattend]"));
    }

    #[test]
    fn windows_disc_has_the_files() {
        let iso = build_iso("VCSETUP", windows_files(&windows(true, false), Some(vec![1, 2, 3]))).unwrap();
        let needle: Vec<u8> = "autounattend.xml".encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
        assert!(iso.windows(needle.len()).any(|w| w == needle.as_slice()));
    }

    #[test]
    fn sha512_crypt_known_vector() {
        // From the reference implementation's test suite (Drepper).
        assert_eq!(
            sha512_crypt_with_salt("Hello world!", "saltstring"),
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        let h = sha512_crypt("secret");
        assert!(h.starts_with("$6$") && h.len() == 3 + 16 + 1 + 86, "{h}");
    }

    #[test]
    fn user_data_structure() {
        let u = UbuntuSetup {
            user: "julian".into(),
            password: "pw".into(),
            full_name: Some("Julian \"J\" L".into()),
            hostname: "ubuntu-vm".into(),
            locale: "de_DE.UTF-8".into(),
            keyboard_layout: "de".into(),
            time_zone: Some("Europe/Berlin".into()),
            desktop: true,
            ssh: true,
        };
        let hash = sha512_crypt(&u.password);
        let y = ubuntu_user_data(&u, &hash);
        assert!(y.starts_with("#cloud-config\nautoinstall:\n  version: 1\n"));
        assert!(y.contains("    username: \"julian\"\n"));
        assert!(y.contains("    realname: \"Julian \\\"J\\\" L\"\n"));
        assert!(y.contains(&format!("    password: \"{hash}\"\n")));
        assert!(y.contains("      name: direct\n"));
        assert!(y.contains("    - open-vm-tools-desktop\n"));
        assert!(y.contains("    install-server: true\n"));
        assert!(y.lines().all(|l| !l.contains('\t')));
        let files = ubuntu_files(&u);
        let iso = build_iso("CIDATA", files).unwrap();
        assert_eq!(&iso[16 * 2048 + 40..16 * 2048 + 46], b"CIDATA");
    }

    #[test]
    fn names_and_defaults() {
        assert_eq!(sanitize_computer_name("Windows 11 (2)", 15), "Windows-11-2");
        assert_eq!(sanitize_computer_name("A very long virtual machine name", 15), "A-very-long-vir");
        assert!(validate_computer_name(&sanitize_computer_name("2024", 15), 15).is_ok());
        assert!(validate_windows_user("a/b").is_err());
        assert!(validate_linux_user("Julian").is_err());
        assert!(validate_linux_user("julian").is_ok());
        let h = HostDefaults { user: "x".into(), locale: "de-DE".into(), keyboard: String::new(), time_zone: "W. Europe Standard Time".into() };
        assert_eq!(UbuntuSetup::from_host(&h), ("de_DE.UTF-8".into(), "de".into(), Some("Europe/Berlin".into())));
    }
}
