# Ordinary completion, parent death during setup, and EOF all use this exact GUID.
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
Import-Module (Join-Path $PSHOME 'Modules/NetSecurity/NetSecurity.psd1');
for ($attempt = 0; $attempt -lt 6; $attempt++) {
    try {
        $r = Get-NetFirewallRule -PolicyStore ActiveStore -Name $env:MVPN_INTERNAL_RULE -ErrorAction SilentlyContinue;
        if ($r) {
            if ($r.Group -ne 'mVPN Wintun internal TCP' -or $r.PolicyStoreSourceType -ne 'Dynamic') {exit 1};
            Remove-NetFirewallRule -PolicyStore ActiveStore -Name $env:MVPN_INTERNAL_RULE;
        };
        exit 0;
    } catch {
        if ($attempt -eq 5) {exit 1};
        Start-Sleep -Milliseconds 250;
    };
}
