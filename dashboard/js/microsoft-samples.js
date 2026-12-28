window.microsoftSamples = {
    commit: '828b3d9288baf165d211b9d0518b93369cc24a32',
    items: [
        { name: 'Attempt to bypass conditional access rule in Microsoft Entra ID', type: 'Analytic Rule', path: 'Solutions/Microsoft Entra ID/Analytic Rules/BypassCondAccessRule.yaml', analyzed: true },
        { name: 'Mass cloud resource deletions time series anomaly', type: 'Analytic Rule', path: 'Solutions/Azure Activity/Analytic Rules/TimeSeriesAnomaly_Mass_Cloud_Resource_Deletions.yaml', analyzed: true },
        { name: 'AWS Security Hub: CloudTrail encryption disabled', type: 'ISOC Custom Detection', path: 'Solutions/AWS Security Hub/XDR Detections/CloudTrailTrailEncryptionDisabled.yaml', analyzed: true },
        { name: 'Azure Activity XDR workbook', type: 'ISOC Workbook', path: 'Solutions/Azure Activity/XDR Workbooks/AzureActivity.json', analyzed: true },
        { name: 'Agents: hard-coded credentials', type: 'Hunting query', path: 'Hunting Queries/AI Agents/AgentsInfoHardCodedCredentials.yaml' },
        { name: 'Agents: instructions changed on published agent', type: 'Hunting query', path: 'Hunting Queries/AI Agents/AgentsInfoInstructionsChangedOnPublishedAgent.yaml' },
        { name: 'ADX Health Playbook', type: 'Playbook', path: 'Playbooks/ADX-Health-Playbook/azuredeploy.json' },
        { name: 'AD4IoT Auto Close Incidents', type: 'Playbook', path: 'Playbooks/AD4IoT-AutoCloseIncidents/azuredeploy.json' },
        { name: 'Azure Activity', type: 'Data connector', path: 'Solutions/Azure Activity/Data Connectors/AzureActivity.json' },
        { name: 'Microsoft Entra ID', type: 'Data connector', path: 'Solutions/Microsoft Entra ID/Data Connectors/template_AzureActiveDirectory.JSON' },
        { name: 'Microsoft Defender XDR', type: 'Data connector', path: 'Solutions/Microsoft Defender XDR/Data Connectors/MicrosoftThreatProtection.JSON' },
        { name: 'Microsoft 365', type: 'Data connector', path: 'Solutions/Microsoft 365/Data Connectors/Microsoft365.JSON' },
        { name: 'Syslog via AMA', type: 'Data connector', path: 'Solutions/Syslog/Data Connectors/template_SyslogAma.json' },
        { name: 'Common Event Format (CEF) via AMA', type: 'Data connector', path: 'Solutions/Common Event Format/Data Connectors/CEF AMA.JSON' },
        { name: '1Password connector definition', type: 'Data connector', path: 'Solutions/1Password/Data Connectors/1Password_ccpv2/1Password_DataConnectorDefinition.json' },
        { name: 'AWS EKS connector definition', type: 'Data connector', path: 'Solutions/AWS EKS/Data Connectors/AWSEKS_ConnectorDefinition.json' },
        { name: 'AADUserInfo parser', type: 'Parser', path: 'Parsers/AADUserInfo/AADUserInfo.txt' },
        { name: 'McAfee Solidcore parser', type: 'Parser', path: 'Parsers/AS-McAfeeSolidcore/AS-McAfeeSolidcore.yaml' },
        { name: 'ASIM Disabled Parsers watchlist', type: 'Watchlist', path: 'ASIM/deploy/Watchlists/ASimDisabledParsers.json' },
        { name: 'ASIM Source Type watchlist', type: 'Watchlist', path: 'ASIM/deploy/Watchlists/ASimSourceType.json' },
        { name: 'Cyble Vision automation rules template', type: 'Automation rule', path: 'Solutions/Cyble Vision/Playbooks/CybleVisionAlert_Status_Update/Azure_Sentinel_automation_rules.json' },
        { name: 'Microsoft AD Tier Model automation rules template', type: 'Automation rule', path: 'Solutions/Microsoft Active Directory Tier Model/Playbooks/MicrosoftADTierModelAutomationRules/azuredeploy.json' }
    ]
};
