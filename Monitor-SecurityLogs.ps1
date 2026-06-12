# Configurations pointing back to your API Gateway
$ApiUrl = "http://localhost:8000/api/v1/alerts/enrich"
$Hostname = $env:COMPUTERNAME

# Query local Windows Event Logs for a single Brute Force indicator (Failed Login)
$FailedLogins = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 1 -ErrorAction SilentlyContinue

if ($FailedLogins) {
    # Extract structural metadata values from XML strings
    $LogXML = [xml]$FailedLogins.ToXml()
    $TargetUser = ($LogXML.Event.EventData.Data | Where-Object {$_.Name -eq "TargetUserName"}).'#text'
    $IpAddress  = ($LogXML.Event.EventData.Data | Where-Object {$_.Name -eq "IpAddress"}).'#text'

    # Build standard schema payload object
    $Payload = @{
        source       = "Datto_RMM_Policy"
        hostname     = $Hostname
        event_id     = 4625
        raw_log      = $FailedLogins.Message
        extracted_ip = if ($IpAddress) { $IpAddress } else { "127.0.0.1" }
        username     = if ($TargetUser) { $TargetUser } else { "Administrator" }
    } | ConvertTo-Json

    Write-Host "Alert condition found! Forwarding telemetry payload to FastAPI Gateway..." -ForegroundColor Cyan
    
    # Send network call directly down to your FastAPI listener endpoint
    $Response = Invoke-RestMethod -Uri $ApiUrl -Method Post -Body $Payload -ContentType "application/json"
    
    Write-Host "Gateway Response Status: $($Response.status)" -ForegroundColor Green
} else {
    Write-Host "No brute force indicators detected on host system. Standing down." -ForegroundColor Yellow
}
