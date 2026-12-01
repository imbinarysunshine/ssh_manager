[CmdletBinding()]
param(
    [switch]$Demo,
    [switch]$NoBrowser,
    [ValidateRange(1024, 65535)]
    [int]$Port
)

$ErrorActionPreference = 'Stop'
$compose = @()
Push-Location -LiteralPath $PSScriptRoot
try {
    $profilePath = Join-Path $env:USERPROFILE '.ssh_access_portal.json'
    $settings = @{}
    if (-not $Demo -and (Test-Path -LiteralPath $profilePath -PathType Leaf)) {
        $profileData = Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
        foreach ($property in $profileData.PSObject.Properties) {
            $settings[$property.Name] = [string]$property.Value
        }
    }

    function Get-Setting([string]$Name, [string]$Default = '') {
        $value = [Environment]::GetEnvironmentVariable($Name)
        if ($value) { return $value }
        if ($settings[$Name]) { return $settings[$Name] }
        return $Default
    }

    function Set-ComposeSetting([string]$Name, [string]$Default = '') {
        $value = Get-Setting $Name $Default
        [Environment]::SetEnvironmentVariable($Name, $value, 'Process')
    }

    function Set-SecretPath([string]$Name, [string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "The file for $Name is missing. Check $profilePath or the environment setting."
        }
        [Environment]::SetEnvironmentVariable($Name, (Get-Item -LiteralPath $Path).FullName, 'Process')
    }

    $defaultOktaFile = Join-Path $env:USERPROFILE '.okta_env'
    $oktaFile = Get-Setting 'OKTA_SECRET_FILE'
    if (-not $oktaFile -and (Test-Path -LiteralPath $defaultOktaFile -PathType Leaf)) {
        $oktaFile = $defaultOktaFile
    }
    $useOkta = -not $Demo -and [bool]$oktaFile
    if (-not $Port) {
        if ($useOkta) { $Port = [int](Get-Setting 'PORTAL_PORT' '8080') }
        else { $Port = 8086 }
    }
    $localUrl = "http://localhost:$Port"
    $env:PORTAL_PORT = [string]$Port
    $project = if ($useOkta) { 'ssh-access-portal' } else { 'ssh-access-portal-demo' }
    $compose = @('compose', '-p', $project, '-f', 'compose.portal.yaml')
    $services = @('web', 'worker')

    if ($useOkta) {
        Set-SecretPath 'OKTA_SECRET_FILE' $oktaFile
        Set-ComposeSetting 'PORTAL_ORIGIN' $localUrl
        Set-ComposeSetting 'OKTA_ISSUER'
        Set-ComposeSetting 'OKTA_CLIENT_ID'
        $compose += @('-f', 'compose.okta.yaml')

        if ((Get-Setting 'JIRA_ENABLED') -eq '1') {
            Set-SecretPath 'JIRA_API_TOKEN_FILE' (Get-Setting 'JIRA_API_TOKEN_FILE' (Join-Path $env:USERPROFILE '.jira_ticket'))
            foreach ($name in @('JIRA_ORIGIN', 'JIRA_EMAIL', 'JIRA_PROJECT_KEY', 'JIRA_ISSUE_TYPE_ID', 'JIRA_SERVICE_DESK_ID', 'JIRA_REQUEST_TYPE_ID')) {
                Set-ComposeSetting $name
            }
            Set-ComposeSetting 'JIRA_PORTAL_ORIGIN' $env:PORTAL_ORIGIN
            if (-not (($env:JIRA_SERVICE_DESK_ID -and $env:JIRA_REQUEST_TYPE_ID) -or
                      ($env:JIRA_PROJECT_KEY -and $env:JIRA_ISSUE_TYPE_ID))) {
                throw 'Set the Jira desk and request type IDs, or the Jira project key and issue type ID.'
            }
            $compose += @('-f', 'compose.jira.yaml')
            $services += 'jira-worker'
        }
        if ((Get-Setting 'OKTA_LOG_ENABLED') -eq '1') {
            Set-SecretPath 'OKTA_LOG_SECRET_FILE' (Get-Setting 'OKTA_LOG_SECRET_FILE' (Join-Path $env:USERPROFILE '.okta_log'))
            Set-ComposeSetting 'OKTA_LOG_AUTH_SCHEME'
            $compose += @('-f', 'compose.okta-log.yaml')
            $services += 'okta-log'
        }
    } else {
        Write-Host 'Starting the isolated demo portal with its own database and SFTP servers.'
    }

    $docker = (Get-Command docker.exe -CommandType Application -ErrorAction SilentlyContinue).Source
    if (-not $docker) { throw 'Install Docker Desktop with Docker Compose, then run this launcher again.' }
    & $docker info --format '{{.OSType}}' 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'Starting Docker Desktop...'
        & $docker desktop start --detach 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $desktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
            if (-not (Test-Path -LiteralPath $desktop -PathType Leaf)) {
                throw 'Docker is unavailable. Open Docker Desktop and retry.'
            }
            Start-Process -FilePath $desktop -WindowStyle Hidden
        }
        $deadline = [DateTime]::UtcNow.AddMinutes(2)
        do {
            Start-Sleep -Seconds 2
            & $docker info --format '{{.OSType}}' 2>$null | Out-Null
        } until ($LASTEXITCODE -eq 0 -or [DateTime]::UtcNow -ge $deadline)
        if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop did not become ready. Check its status and retry.' }
    }
    $engine = & $docker info --format '{{.OSType}}'
    if ($LASTEXITCODE -ne 0 -or $engine -ne 'linux') { throw 'Docker Desktop must be running Linux containers.' }

    Write-Host "Building and starting $project..."
    & $docker @compose up --build --wait --wait-timeout 180 @services
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose could not start $project." }

    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    do {
        $ready = $false
        try {
            $response = Invoke-WebRequest -Uri $localUrl -UseBasicParsing -TimeoutSec 3
            $ready = $response.StatusCode -eq 200 -and $response.Content -match 'SFTP Access'
        } catch {
            if ([DateTime]::UtcNow -lt $deadline) { Start-Sleep -Seconds 2 }
        }
        if ($ready) { break }
        if ([DateTime]::UtcNow -lt $deadline) { Start-Sleep -Seconds 1 }
    } until ([DateTime]::UtcNow -ge $deadline)
    if (-not $ready) { throw "The SFTP Access portal did not respond at $localUrl." }

    Write-Host "SFTP Access is ready at $localUrl"
    if (-not $NoBrowser) { Start-Process $localUrl }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    if ($docker -and $compose.Count) { & $docker @compose ps --all }
    exit 1
} finally {
    Pop-Location
}
