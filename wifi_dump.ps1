<#
    wifi_dump.ps1 - dump saved Wi-Fi passwords WITHOUT admin rights.
    WlanSvc (LocalSystem) decrypts keyMaterial; this script only asks.
    Run from a normal (non-elevated) shell.
#>

param(
    [string]$ExportPath = "",
    [switch]$UseNetsh,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'

function Write-Header { param($t) Write-Host "`n=== $t ===" -ForegroundColor Cyan }

$wlanSrc = @'
using System;
using System.Runtime.InteropServices;

public static class Wlan
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WLAN_INTERFACE_INFO
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strInterfaceDescription;
        public int isState;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WLAN_PROFILE_INFO
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strProfileName;
        public int dwFlags;
    }

    [DllImport("wlanapi.dll")]
    public static extern int WlanOpenHandle(int dwClientVersion, IntPtr pReserved, out int pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    public static extern int WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    public static extern int WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    public static extern int WlanGetProfileList(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pReserved, out IntPtr ppProfileList);

    [DllImport("wlanapi.dll")]
    public static extern int WlanGetProfile(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        [MarshalAs(UnmanagedType.LPWStr)] string strProfileName,
        IntPtr pReserved,
        out IntPtr pstrProfileXml,
        ref int pdwFlags,
        out int pdwGrantedAccess);

    [DllImport("wlanapi.dll")]
    public static extern void WlanFreeMemory(IntPtr pMemory);

    // wlanapi.h: WLAN_PROFILE_GROUP_POLICY=0x1, WLAN_PROFILE_USER=0x2, WLAN_PROFILE_GET_PLAINTEXT_KEY=0x4
    public const int WLAN_PROFILE_GET_PLAINTEXT_KEY = 4;

    public static string[] GetInterfaces(out Guid[] guids)
    {
        IntPtr handle; int neg;
        int rc = WlanOpenHandle(2, IntPtr.Zero, out neg, out handle);
        if (rc != 0) throw new Exception("WlanOpenHandle failed: " + rc);
        try
        {
            IntPtr listPtr;
            rc = WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr);
            if (rc != 0) throw new Exception("WlanEnumInterfaces failed: " + rc);
            try
            {
                int count = Marshal.ReadInt32(listPtr, 0);
                int entrySize = Marshal.SizeOf(typeof(WLAN_INTERFACE_INFO));
                IntPtr first = (IntPtr)((long)listPtr + 8);
                string[] names = new string[count];
                guids = new Guid[count];
                for (int i = 0; i < count; i++)
                {
                    WLAN_INTERFACE_INFO info = (WLAN_INTERFACE_INFO)Marshal.PtrToStructure(
                        (IntPtr)((long)first + (long)i * entrySize), typeof(WLAN_INTERFACE_INFO));
                    names[i] = info.strInterfaceDescription;
                    guids[i] = info.InterfaceGuid;
                }
                return names;
            }
            finally { WlanFreeMemory(listPtr); }
        }
        finally { WlanCloseHandle(handle, IntPtr.Zero); }
    }

    public static string[] GetProfileNames(Guid guid)
    {
        IntPtr handle; int neg;
        int rc = WlanOpenHandle(2, IntPtr.Zero, out neg, out handle);
        if (rc != 0) throw new Exception("WlanOpenHandle failed: " + rc);
        try
        {
            Guid g = guid;
            IntPtr listPtr;
            rc = WlanGetProfileList(handle, ref g, IntPtr.Zero, out listPtr);
            if (rc != 0) throw new Exception("WlanGetProfileList failed: " + rc);
            try
            {
                int count = Marshal.ReadInt32(listPtr, 0);
                int entrySize = Marshal.SizeOf(typeof(WLAN_PROFILE_INFO));
                IntPtr first = (IntPtr)((long)listPtr + 8);
                string[] names = new string[count];
                for (int i = 0; i < count; i++)
                {
                    WLAN_PROFILE_INFO info = (WLAN_PROFILE_INFO)Marshal.PtrToStructure(
                        (IntPtr)((long)first + (long)i * entrySize), typeof(WLAN_PROFILE_INFO));
                    names[i] = info.strProfileName;
                }
                return names;
            }
            finally { WlanFreeMemory(listPtr); }
        }
        finally { WlanCloseHandle(handle, IntPtr.Zero); }
    }

    public static string GetProfileXml(Guid guid, string profileName, out int grantedAccess)
    {
        IntPtr handle; int neg;
        int rc = WlanOpenHandle(2, IntPtr.Zero, out neg, out handle);
        if (rc != 0) throw new Exception("WlanOpenHandle failed: " + rc);
        try
        {
            Guid g = guid;
            IntPtr xmlPtr;
            int flags = WLAN_PROFILE_GET_PLAINTEXT_KEY;
            rc = WlanGetProfile(handle, ref g, profileName, IntPtr.Zero, out xmlPtr, ref flags, out grantedAccess);
            if (rc != 0) throw new Exception("WlanGetProfile failed: " + rc);
            try { return Marshal.PtrToStringUni(xmlPtr); }
            finally { WlanFreeMemory(xmlPtr); }
        }
        finally { WlanCloseHandle(handle, IntPtr.Zero); }
    }
}
'@

function Get-KeyFromXml {
    param([string]$xml)
    $m = [regex]::Match($xml, '<keyMaterial>(.*?)</keyMaterial>', 'Singleline')
    if (-not $m.Success) { return $null }
    return [System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value)
}

function Get-TagFromXml {
    param([string]$xml, [string]$tag)
    $m = [regex]::Match($xml, "<$tag>(.*?)</$tag>", 'Singleline')
    if ($m.Success) { return $m.Groups[1].Value }
    return ""
}

$results = New-Object System.Collections.Generic.List[object]

if (-not $UseNetsh) {
    Write-Header "WinAPI: WlanGetProfile + WLAN_PROFILE_GET_PLAINTEXT_KEY"
    Add-Type -TypeDefinition $wlanSrc -ErrorAction Stop

    $guids = $null
    $ifaces = [Wlan]::GetInterfaces([ref]$guids)
    for ($i = 0; $i -lt $ifaces.Count; $i++) {
        Write-Host ("interface: {0}" -f $ifaces[$i]) -ForegroundColor DarkGray
        $names = [Wlan]::GetProfileNames($guids[$i])
        foreach ($n in $names) {
            $granted = 0
            try {
                $xml = [Wlan]::GetProfileXml($guids[$i], $n, [ref]$granted)
                $key = Get-KeyFromXml $xml
                $pw = "<no PSK: WPA3-SAE / 802.1X / open>"
                if ($key) { $pw = $key }
                $results.Add([pscustomobject]@{
                    SSID           = Get-TagFromXml $xml 'name'
                    Authentication = Get-TagFromXml $xml 'authentication'
                    Encryption     = Get-TagFromXml $xml 'encryption'
                    Password       = $pw
                    Source         = 'WlanAPI'
                })
            }
            catch {
                $msg = "<error: " + $_.Exception.Message + ">"
                $results.Add([pscustomobject]@{
                    SSID           = $n
                    Authentication = ''
                    Encryption     = ''
                    Password       = $msg
                    Source         = 'WlanAPI'
                })
            }
        }
    }
}
else {
    # language-independent fallback: netsh exports XML with plaintext key when key=clear
    Write-Header "netsh export profile key=clear (fallback)"
    $tmp = Join-Path $env:TEMP ("wifi_dump_" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        netsh wlan export profile key=clear folder="$tmp" | Out-Null
        $xmls = Get-ChildItem -LiteralPath $tmp -Filter *.xml -ErrorAction SilentlyContinue
        foreach ($x in $xmls) {
            try {
                $raw = Get-Content -LiteralPath $x.FullName -Raw
                $key = Get-KeyFromXml $raw
                $pw = "<no PSK>"
                if ($key) { $pw = $key }
                $results.Add([pscustomobject]@{
                    SSID           = Get-TagFromXml $raw 'name'
                    Authentication = Get-TagFromXml $raw 'authentication'
                    Encryption     = Get-TagFromXml $raw 'encryption'
                    Password       = $pw
                    Source         = 'netsh-export'
                })
            }
            catch {
                $msg = "<parse error: " + $_.Exception.Message + ">"
                $results.Add([pscustomobject]@{ SSID = $x.Name; Authentication = ''; Encryption = ''; Password = $msg; Source = 'netsh-export' })
            }
        }
    }
    finally { try { [System.IO.Directory]::Delete($tmp, $true) } catch { } }
}

Write-Header "Result"
$results | Format-Table -AutoSize

if ($ExportPath) {
    if ($Json) {
        $results | ConvertTo-Json -Depth 3 | Out-File -FilePath $ExportPath -Encoding UTF8
    } else {
        $results | Export-Csv -LiteralPath $ExportPath -NoTypeInformation -Encoding UTF8
    }
    Write-Host ("`nsaved: " + $ExportPath) -ForegroundColor Green
}

Write-Host ("`ntotal profiles: " + $results.Count) -ForegroundColor Green
