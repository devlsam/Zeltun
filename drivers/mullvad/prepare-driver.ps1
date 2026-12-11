[CmdletBinding()]
param(
    [string]$Destination,
    [switch]$Install
)

$scriptDirectory = [IO.Path]::GetDirectoryName($MyInvocation.MyCommand.Path)
& (Join-Path $scriptDirectory '..\ghost-lane\prepare-driver.ps1') @PSBoundParameters
