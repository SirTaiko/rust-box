# The guardian passes these fixed commands to Windows PowerShell. Statements are
# explicitly terminated because the native launcher joins the lines with spaces.
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
try {
    Import-Module (Join-Path $PSHOME 'Modules/NetSecurity/NetSecurity.psd1');
    Import-Module (Join-Path $PSHOME 'Modules/NetAdapter/NetAdapter.psd1');
    $adapter = Get-NetAdapter -IncludeHidden -InterfaceIndex ([int]$env:MVPN_INTERNAL_INDEX);
    if ([guid]$adapter.InterfaceGuid -ne [guid]$env:MVPN_INTERNAL_GUID) { throw 'Virtual interface ownership changed' };
    $program = $env:MVPN_INTERNAL_EXE;
    if ($program.StartsWith('\\?\UNC\')) {
        $program = '\\' + $program.Substring(8);
    } elseif ($program.StartsWith('\\?\')) {
        $program = $program.Substring(4);
    };
    if (Get-NetFirewallRule -Name $env:MVPN_INTERNAL_RULE -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {
        [Console]::Out.WriteLine('ERROR collision'); exit 2;
    };
    $filter = @{
        Name          = $env:MVPN_INTERNAL_RULE;
        DisplayName   = 'mVPN Wintun internal TCP';
        Group         = 'mVPN Wintun internal TCP';
        PolicyStore   = 'ActiveStore';
        Profile       = 'Any';
        Direction     = 'Inbound';
        Action        = 'Allow';
        Enabled       = 'True';
        Program       = $program;
        Protocol      = 'TCP';
        InterfaceAlias = $adapter.Name;
        LocalAddress  = ([ipaddress]$env:MVPN_INTERNAL_LOCAL).ToString();
        RemoteAddress = ([ipaddress]$env:MVPN_INTERNAL_PEER).ToString();
        LocalPort     = [uint16]$env:MVPN_INTERNAL_PORT;
    };
    New-NetFirewallRule @filter | Out-Null;
    $active = Get-NetFirewallRule -PolicyStore ActiveStore -Name $env:MVPN_INTERNAL_RULE;
    if ($active.Action -ne 'Allow' -or $active.PolicyStoreSourceType -ne 'Dynamic') {
        throw 'Dynamic Defender rule is unavailable';
    };
    [Console]::Out.WriteLine('READY');
    [Console]::Out.Flush();
    exit 0;
} catch {
    [Console]::Out.WriteLine(('ERROR {0:X8}' -f $_.Exception.HResult));
    exit 1;
}
