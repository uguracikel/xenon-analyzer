; =============================================================================
;  Xenon Analyzer — Inno Setup kurulum betiği
;  Derleme (GitHub Actions veya elle):
;    iscc /DMyAppVersion=0.1.0 /DPublishDir=..\publish installer\XenonAnalyzer.iss
;  Beklenen klasörler:
;    {PublishDir}\service   (XenonAnalyzer.Service.exe, self-contained win-x64)
;    {PublishDir}\desktop   (XenonAnalyzer.exe, self-contained win-x64)
;    {PublishDir}\tools     (FortiLogSimulator.exe, isteğe bağlı)
;    {PublishDir}\redist\MicrosoftEdgeWebview2Setup.exe (isteğe bağlı)
; =============================================================================

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif
#ifndef PublishDir
  #define PublishDir "..\publish"
#endif

#define MyAppName "Xenon Analyzer"
#define MyAppPublisher "Uğur Açıkel"
#define MyAppURL "https://uguracikel.com.tr"
#define ServiceName "XenonAnalyzer"
#define ServiceExe "XenonAnalyzer.Service.exe"
#define DesktopExe "XenonAnalyzer.exe"

[Setup]
AppId={{6C1B7E4A-2F3D-4E8B-9A51-7D0C2B9E4F10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\Xenon Analyzer
DefaultGroupName=Xenon Analyzer
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir=Output
OutputBaseFilename=XenonAnalyzer-Setup-{#MyAppVersion}
SetupIconFile=xenon.ico
UninstallDisplayIcon={app}\desktop\{#DesktopExe}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
VersionInfoVersion={#MyAppVersion}

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
turkish.CompTools=Test aracı (FortiLogSimulator)
english.CompTools=Test tool (FortiLogSimulator)
turkish.TaskDesktopIcon=Masaüstü kısayolu oluştur
english.TaskDesktopIcon=Create a desktop shortcut
turkish.TaskAutostart=Windows açılışında sistem tepsisinde başlat
english.TaskAutostart=Start in the system tray when Windows starts

[Types]
Name: "full"; Description: "Tam kurulum"
Name: "custom"; Description: "Özel kurulum"; Flags: iscustom

[Components]
Name: "main"; Description: "Xenon Analyzer (servis + masaüstü)"; Types: full custom; Flags: fixed
Name: "tools"; Description: "{cm:CompTools}"; Types: custom

[Tasks]
Name: "desktopicon"; Description: "{cm:TaskDesktopIcon}"
Name: "autostart"; Description: "{cm:TaskAutostart}"

[Dirs]
; Ayar klasörü (%ProgramData%\XenonAnalyzer): yalnızca yöneticiler ve SYSTEM (config.json, sertifika, anahtarlar)
Name: "{commonappdata}\XenonAnalyzer"; Permissions: admins-full system-full; Flags: uninsneveruninstall
; Genel klasör: masaüstü uygulamasının okuduğu sertifika (yalnızca genel kısım) ve port bilgisi
Name: "{commonappdata}\XenonAnalyzer\public"; Permissions: users-readexec admins-full system-full; Flags: uninsneveruninstall
; Veri klasörü farklı bir diske seçildiyse onu da kısıtla
Name: "{code:GetDataDir}"; Permissions: admins-full system-full; Flags: uninsneveruninstall

[Files]
Source: "{#PublishDir}\service\*"; DestDir: "{app}\service"; Components: main; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PublishDir}\desktop\*"; DestDir: "{app}\desktop"; Components: main; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PublishDir}\tools\*"; DestDir: "{app}\tools"; Components: tools; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "{#PublishDir}\redist\MicrosoftEdgeWebview2Setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall skipifsourcedoesntexist
Source: "..\docs\KULLANIM.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\docs\FORTIGATE-KURULUM.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\Xenon Analyzer"; Filename: "{app}\desktop\{#DesktopExe}"
Name: "{group}\Paneli tarayıcıda aç"; Filename: "https://localhost:{code:GetWebPort}/"
Name: "{group}\Kullanım kılavuzu"; Filename: "{app}\KULLANIM.md"
Name: "{group}\Xenon Analyzer'ı kaldır"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Xenon Analyzer"; Filename: "{app}\desktop\{#DesktopExe}"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "XenonAnalyzer"; \
  ValueData: """{app}\desktop\{#DesktopExe}"" --tray"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{tmp}\MicrosoftEdgeWebview2Setup.exe"; Parameters: "/silent /install"; StatusMsg: "WebView2 Runtime kuruluyor..."; \
  Check: NeedsWebView2; Flags: waituntilterminated skipifdoesntexist
Filename: "{app}\desktop\{#DesktopExe}"; Description: "Xenon Analyzer'ı aç"; Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "{sys}\timeout.exe"; Parameters: "/t 3 /nobreak"; Flags: runhidden waituntilterminated; RunOnceId: "WaitSvc"
Filename: "{sys}\sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DelSvc"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Xenon Analyzer Web"""; Flags: runhidden waituntilterminated; RunOnceId: "FwWeb"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Xenon Analyzer Syslog UDP"""; Flags: runhidden waituntilterminated; RunOnceId: "FwUdp"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Xenon Analyzer Syslog TCP"""; Flags: runhidden waituntilterminated; RunOnceId: "FwTcp"
Filename: "{sys}\taskkill.exe"; Parameters: "/f /im {#DesktopExe}"; Flags: runhidden waituntilterminated; RunOnceId: "KillDesktop"

[Code]
const
  EnvPassword = 'XENON_SETUP_ADMIN_PASSWORD';

var
  DataDirPage: TInputDirWizardPage;
  PortsPage: TInputQueryWizardPage;
  SourcesPage: TInputQueryWizardPage;
  AdminPage: TInputQueryWizardPage;
  IsUpgrade: Boolean;

function SetEnvironmentVariable(lpName: String; lpValue: String): BOOL;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

function DefaultDataDir: String;
begin
  Result := ExpandConstant('{commonappdata}\XenonAnalyzer');
end;

function GetDataDir(Param: String): String;
begin
  if (DataDirPage <> nil) and (DataDirPage.Values[0] <> '') then
    Result := DataDirPage.Values[0]
  else
    Result := DefaultDataDir;
end;

function GetWebPort(Param: String): String;
begin
  if (PortsPage <> nil) and (PortsPage.Values[0] <> '') then
    Result := PortsPage.Values[0]
  else
    Result := '8443';
end;

function ServiceExists: Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function NeedsWebView2: Boolean;
var
  V: String;
begin
  Result := not (
    RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', V) or
    RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', V)) or (V = '') or (V = '0.0.0.0');
end;

function IsValidPort(S: String): Boolean;
var
  N: Integer;
begin
  N := StrToIntDef(Trim(S), -1);
  Result := (N >= 1) and (N <= 65535);
end;

function HasClass(S: String; Kind: Integer): Boolean;
var
  I: Integer;
  C: Char;
begin
  Result := False;
  for I := 1 to Length(S) do
  begin
    C := S[I];
    case Kind of
      0: if (C >= 'a') and (C <= 'z') then Result := True;
      1: if (C >= 'A') and (C <= 'Z') then Result := True;
      2: if (C >= '0') and (C <= '9') then Result := True;
      3: if not (((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or ((C >= '0') and (C <= '9'))) then Result := True;
    end;
    if Result then Exit;
  end;
end;

function PasswordStrong(P: String): Boolean;
var
  Classes: Integer;
begin
  Classes := 0;
  if HasClass(P, 0) then Classes := Classes + 1;
  if HasClass(P, 1) then Classes := Classes + 1;
  if HasClass(P, 2) then Classes := Classes + 1;
  if HasClass(P, 3) then Classes := Classes + 1;
  Result := (Length(P) >= 10) and (Classes >= 3);
end;

{ JSON metni içinde güvenli dize (\ ve " kaçışları) }
function JsonEscape(S: String): String;
begin
  Result := S;
  StringChangeEx(Result, '\', '\\', True);
  StringChangeEx(Result, '"', '\"', True);
end;

{ "10.0.0.1, 10.0.0.2" -> "\"10.0.0.1\", \"10.0.0.2\"" }
function SourcesToJson(S: String): String;
var
  Part: String;
  P: Integer;
begin
  Result := '';
  S := Trim(S);
  StringChangeEx(S, ';', ',', True);
  StringChangeEx(S, ' ', ',', True);
  while S <> '' do
  begin
    P := Pos(',', S);
    if P = 0 then begin Part := S; S := ''; end
    else begin Part := Copy(S, 1, P - 1); Delete(S, 1, P); end;
    Part := Trim(Part);
    if Part <> '' then
    begin
      if Result <> '' then Result := Result + ', ';
      Result := Result + '"' + JsonEscape(Part) + '"';
    end;
  end;
end;

procedure InitializeWizard;
begin
  IsUpgrade := ServiceExists or FileExists(DefaultDataDir + '\config.json');

  DataDirPage := CreateInputDirPage(wpSelectDir,
    'Veri klasörü', 'Loglar ve veritabanı nerede saklansın?',
    'Log veritabanı zamanla büyür (günde birkaç yüz MB olabilir). Gerekirse geniş bir disk seçin.',
    False, '');
  DataDirPage.Add('');
  DataDirPage.Values[0] := DefaultDataDir;

  PortsPage := CreateInputQueryPage(DataDirPage.ID,
    'Portlar', 'Web panel ve syslog portları',
    'FortiGate logları bu portlara gönderecek. Varsayılanlar çoğu kurulum için uygundur.');
  PortsPage.Add('Web panel HTTPS portu:', False);
  PortsPage.Add('Syslog UDP portu:', False);
  PortsPage.Add('Syslog TCP portu (FortiGate "reliable" modu):', False);
  PortsPage.Values[0] := '8443';
  PortsPage.Values[1] := '514';
  PortsPage.Values[2] := '601';

  SourcesPage := CreateInputQueryPage(PortsPage.ID,
    'FortiGate cihazları', 'Hangi cihazlardan log kabul edilsin?',
    'Logu gönderecek FortiGate''lerin IP adreslerini virgülle ayırarak yazın (ör. 192.168.100.200). ' +
    'Boş bırakırsanız her kaynaktan log kabul edilir (önerilmez; sonradan değiştirilebilir).');
  SourcesPage.Add('FortiGate IP adresleri:', False);

  AdminPage := CreateInputQueryPage(SourcesPage.ID,
    'Yönetici hesabı', 'Web panele giriş için yönetici hesabı',
    'Şifre en az 10 karakter olmalı ve büyük harf, küçük harf, rakam ve sembolden en az üçünü içermelidir.');
  AdminPage.Add('Kullanıcı adı:', False);
  AdminPage.Add('Şifre:', True);
  AdminPage.Add('Şifre (tekrar):', True);
  AdminPage.Values[0] := 'admin';
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  { Güncellemede ayar sayfalarını atla: mevcut ayarlar ve kullanıcılar korunur }
  Result := IsUpgrade and ((PageID = DataDirPage.ID) or (PageID = PortsPage.ID) or (PageID = SourcesPage.ID) or (PageID = AdminPage.ID));
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = PortsPage.ID then
  begin
    if not (IsValidPort(PortsPage.Values[0]) and IsValidPort(PortsPage.Values[1]) and IsValidPort(PortsPage.Values[2])) then
    begin
      MsgBox('Portlar 1-65535 arasında olmalı.', mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = AdminPage.ID then
  begin
    if Length(Trim(AdminPage.Values[0])) < 3 then
    begin
      MsgBox('Kullanıcı adı en az 3 karakter olmalı.', mbError, MB_OK);
      Result := False;
    end
    else if AdminPage.Values[1] <> AdminPage.Values[2] then
    begin
      MsgBox('Şifreler eşleşmiyor.', mbError, MB_OK);
      Result := False;
    end
    else if not PasswordStrong(AdminPage.Values[1]) then
    begin
      MsgBox('Şifre en az 10 karakter olmalı ve büyük harf, küçük harf, rakam ve sembolden en az üçünü içermeli.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  { Güncelleme: dosyalar kilitli olmasın diye servisi ve masaüstü uygulamasını durdur }
  if ServiceExists then
  begin
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, Code);
    Sleep(4000);
  end;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/f /im {#DesktopExe}', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

procedure WriteConfig;
var
  Json, DataDir, Sources: String;
begin
  DataDir := GetDataDir('');
  Sources := SourcesToJson(SourcesPage.Values[0]);
  Json :=
    '{' + #13#10 +
    '  "Xenon": {' + #13#10 +
    '    "DataDirectory": "' + JsonEscape(DataDir) + '",' + #13#10 +
    '    "Web": { "HttpsPort": ' + Trim(PortsPage.Values[0]) + ' },' + #13#10 +
    '    "Syslog": {' + #13#10 +
    '      "UdpPort": ' + Trim(PortsPage.Values[1]) + ',' + #13#10 +
    '      "TcpPorts": [ ' + Trim(PortsPage.Values[2]) + ' ],' + #13#10 +
    '      "AllowedSources": [ ' + Sources + ' ]' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10;
  { Servis ayarları her zaman %ProgramData%\XenonAnalyzer\config.json'dan okur }
  ForceDirectories(DefaultDataDir);
  SaveStringToFile(DefaultDataDir + '\config.json', Json, False);
end;

procedure AddFirewallRules;
var
  Code: Integer;
  RemoteIp, Sources: String;
begin
  Sources := Trim(SourcesPage.Values[0]);
  StringChangeEx(Sources, ' ', '', True);
  StringChangeEx(Sources, ';', ',', True);
  if Sources = '' then RemoteIp := 'any' else RemoteIp := Sources;

  Exec(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name="Xenon Analyzer Web"', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name="Xenon Analyzer Syslog UDP"', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\netsh.exe'), 'advfirewall firewall delete rule name="Xenon Analyzer Syslog TCP"', '', SW_HIDE, ewWaitUntilTerminated, Code);

  Exec(ExpandConstant('{sys}\netsh.exe'),
    'advfirewall firewall add rule name="Xenon Analyzer Web" dir=in action=allow protocol=TCP localport=' + Trim(PortsPage.Values[0]) + ' profile=domain,private',
    '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\netsh.exe'),
    'advfirewall firewall add rule name="Xenon Analyzer Syslog UDP" dir=in action=allow protocol=UDP localport=' + Trim(PortsPage.Values[1]) + ' remoteip=' + RemoteIp,
    '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\netsh.exe'),
    'advfirewall firewall add rule name="Xenon Analyzer Syslog TCP" dir=in action=allow protocol=TCP localport=' + Trim(PortsPage.Values[2]) + ' remoteip=' + RemoteIp,
    '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

procedure InstallService;
var
  Code: Integer;
  Exe: String;
begin
  Exe := ExpandConstant('{app}\service\{#ServiceExe}');
  if not ServiceExists then
  begin
    Exec(ExpandConstant('{sys}\sc.exe'),
      'create {#ServiceName} binPath= "\"' + Exe + '\"" start= delayed-auto DisplayName= "Xenon Analyzer"',
      '', SW_HIDE, ewWaitUntilTerminated, Code);
    Exec(ExpandConstant('{sys}\sc.exe'),
      'description {#ServiceName} "FortiGate syslog toplama ve analiz servisi (Xenon Analyzer)"',
      '', SW_HIDE, ewWaitUntilTerminated, Code);
    { Çökerse 1 dakika sonra yeniden başlat }
    Exec(ExpandConstant('{sys}\sc.exe'),
      'failure {#ServiceName} reset= 86400 actions= restart/60000/restart/60000/restart/60000',
      '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;

procedure CreateAdmin;
var
  Code: Integer;
begin
  { Şifre komut satırında görünmesin: ortam değişkeniyle alt sürece aktarılır }
  SetEnvironmentVariable(EnvPassword, AdminPage.Values[1]);
  if not Exec(ExpandConstant('{app}\service\{#ServiceExe}'),
      '--create-admin "' + Trim(AdminPage.Values[0]) + '" --password-env ' + EnvPassword,
      ExpandConstant('{app}\service'), SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
  begin
    MsgBox('Yönetici hesabı oluşturulamadı (kod ' + IntToStr(Code) + '). Panel ilk açılışta, bu bilgisayardan yönetici oluşturmanızı isteyecek.', mbError, MB_OK);
  end;
  SetEnvironmentVariable(EnvPassword, '');
end;

procedure StartService;
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'start {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if not IsUpgrade then
    begin
      WizardForm.StatusLabel.Caption := 'Ayarlar yazılıyor...';
      WriteConfig;
      WizardForm.StatusLabel.Caption := 'Güvenlik duvarı kuralları ekleniyor...';
      AddFirewallRules;
      WizardForm.StatusLabel.Caption := 'Yönetici hesabı oluşturuluyor...';
      CreateAdmin;
    end;
    WizardForm.StatusLabel.Caption := 'Servis kuruluyor ve başlatılıyor...';
    InstallService;
    StartService;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if DirExists(DefaultDataDir) then
      if MsgBox('Log veritabanı ve ayarlar da silinsin mi?' + #13#10 + DefaultDataDir + #13#10#13#10 +
                'Hayır derseniz veriler korunur ve yeniden kurulumda kullanılır.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DefaultDataDir, True, True, True);
  end;
end;
